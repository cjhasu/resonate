#define RS_LOG_TAG "mdns"

#include "core/airplay/dnssd/mdns_browser.h"

#include <algorithm>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>
#include <unistd.h>

#include "core/util/log.h"

namespace resonate::dnssd {
namespace {
constexpr size_t kMaxPacket = 9000;  // mDNS allows jumbo responses
}

MdnsBrowser::MdnsBrowser() = default;

MdnsBrowser::~MdnsBrowser() { stop(); }

void MdnsBrowser::set_callback(Callback cb) {
  std::lock_guard<std::mutex> lock(mu_);
  callback_ = std::move(cb);
}

void MdnsBrowser::set_error(const std::string& err) {
  std::lock_guard<std::mutex> lock(mu_);
  last_error_ = err;
  RS_WARN("%s", err.c_str());
}

std::string MdnsBrowser::last_error() const {
  std::lock_guard<std::mutex> lock(mu_);
  return last_error_;
}

bool MdnsBrowser::open_socket() {
  fd_ = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (fd_ < 0) {
    set_error(std::string("socket: ") + strerror(errno));
    return false;
  }

  int yes = 1;
  ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
#ifdef SO_REUSEPORT
  ::setsockopt(fd_, SOL_SOCKET, SO_REUSEPORT, &yes, sizeof(yes));
#endif

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  // Port choice is a trade-off with no clean answer when mDNSResponder is
  // running. On 5353 we share the port via SO_REUSEPORT and the kernel hands
  // each datagram to just one socket -- often the system responder. On an
  // ephemeral port we get unicast (QU) replies reliably but miss the
  // multicast answers that Apple devices send regardless of the QU bit.
  // 5353 is the lesser evil: it catches multicast answers and announcements,
  // and discovery is best-effort anyway -- a known receiver is addressed by
  // IP. If this machine sees only its own services, that is this contention,
  // not an absent speaker: compare against `dns-sd -B _airplay._tcp`.
  addr.sin_port = htons(kMdnsPort);
  if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
    RS_WARN("port 5353 busy (%s); on an ephemeral port we miss multicast "
            "responses", strerror(errno));
    addr.sin_port = 0;
    if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
      set_error(std::string("bind: ") + strerror(errno));
      ::close(fd_);
      fd_ = -1;
      return false;
    }
  }

  // Join on EVERY usable interface, not INADDR_ANY. With INADDR_ANY the
  // kernel picks one, and on a machine with virtual adapters (Parallels,
  // VPNs) that is routinely not the one the speakers are on -- the browser
  // then sees only services advertised locally, while `dns-sd -B` on the
  // same machine lists every device. Joining each interface costs nothing
  // and makes discovery independent of interface ordering.
  int joined = 0;
  ifaddrs* ifa_list = nullptr;
  if (::getifaddrs(&ifa_list) == 0) {
    for (ifaddrs* ifa = ifa_list; ifa != nullptr; ifa = ifa->ifa_next) {
      if (ifa->ifa_addr == nullptr) continue;
      if (ifa->ifa_addr->sa_family != AF_INET) continue;
      if ((ifa->ifa_flags & IFF_UP) == 0) continue;
      if ((ifa->ifa_flags & IFF_LOOPBACK) != 0) continue;
      if ((ifa->ifa_flags & IFF_MULTICAST) == 0) continue;

      const auto* sin = reinterpret_cast<const sockaddr_in*>(ifa->ifa_addr);
      ip_mreq mreq{};
      mreq.imr_multiaddr.s_addr = inet_addr(kMdnsGroupV4);
      mreq.imr_interface = sin->sin_addr;
      if (::setsockopt(fd_, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq,
                       sizeof(mreq)) == 0) {
        ++joined;
        if (send_if_.s_addr == 0) {
          send_if_ = sin->sin_addr;
          if (ifa->ifa_netmask != nullptr) {
            send_mask_ =
                reinterpret_cast<const sockaddr_in*>(ifa->ifa_netmask)->sin_addr;
          }
        }
        RS_INFO("joined mDNS group on %s (%s)", ifa->ifa_name,
                inet_ntoa(sin->sin_addr));
      } else if (errno != EADDRINUSE) {
        RS_DEBUG("IP_ADD_MEMBERSHIP on %s: %s", ifa->ifa_name,
                 strerror(errno));
      }
    }
    ::freeifaddrs(ifa_list);
  }
  if (joined == 0) {
    // Nothing enumerated -- fall back to letting the kernel choose.
    ip_mreq mreq{};
    mreq.imr_multiaddr.s_addr = inet_addr(kMdnsGroupV4);
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);
    if (::setsockopt(fd_, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq,
                     sizeof(mreq)) < 0) {
      RS_DEBUG("IP_ADD_MEMBERSHIP: %s", strerror(errno));
    }
  } else {
    RS_INFO("mDNS: joined on %d interface(s)", joined);
    if (send_if_.s_addr != 0) {
      if (::setsockopt(fd_, IPPROTO_IP, IP_MULTICAST_IF, &send_if_,
                       sizeof(send_if_)) < 0) {
        RS_DEBUG("IP_MULTICAST_IF: %s", strerror(errno));
      }
    }
  }

  const unsigned char ttl = 255;  // required by RFC 6762
  ::setsockopt(fd_, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));
  const unsigned char loop = 1;
  ::setsockopt(fd_, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop));

  timeval tv{};
  tv.tv_sec = 0;
  tv.tv_usec = 250000;
  ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

  // A second socket, on an ephemeral port, used only to ASK.
  //
  // Queries carry the QU bit, so receivers answer by unicast to the port the
  // query came from. Sending those queries from fd_ loses answers: port 5353
  // is shared with the system responder through SO_REUSEPORT, and the kernel
  // hands each inbound unicast datagram to exactly one socket of the group,
  // chosen by hashing the 4-tuple. The hash covers the source address, so the
  // loss is per-receiver and total -- a HomePod whose hash lands on mdnsd is
  // invisible forever while other speakers answer normally. That is not a
  // theory: it is what hid "Main Bedroom" while the TV and the Mac appeared.
  //
  // Nothing else holds this port, so its replies cannot be taken. fd_ stays
  // on 5353 for the multicast announcements receivers send unprompted.
  query_fd_ = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (query_fd_ < 0) {
    RS_WARN("query socket: %s; falling back to asking from 5353",
            strerror(errno));
  } else {
    sockaddr_in qaddr{};
    qaddr.sin_family = AF_INET;
    qaddr.sin_addr.s_addr = htonl(INADDR_ANY);
    qaddr.sin_port = 0;  // kernel picks
    if (::bind(query_fd_, reinterpret_cast<sockaddr*>(&qaddr),
               sizeof(qaddr)) < 0) {
      RS_WARN("query bind: %s", strerror(errno));
      ::close(query_fd_);
      query_fd_ = -1;
    } else {
      if (send_if_.s_addr != 0) {
        ::setsockopt(query_fd_, IPPROTO_IP, IP_MULTICAST_IF, &send_if_,
                     sizeof(send_if_));
      }
      ::setsockopt(query_fd_, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));
      ::setsockopt(query_fd_, IPPROTO_IP, IP_MULTICAST_LOOP, &loop,
                   sizeof(loop));
      ::setsockopt(query_fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      sockaddr_in got{};
      socklen_t got_len = sizeof(got);
      if (::getsockname(query_fd_, reinterpret_cast<sockaddr*>(&got),
                        &got_len) == 0) {
        RS_INFO("mDNS querier on port %d", ntohs(got.sin_port));
      }
    }
  }
  return true;
}

void MdnsBrowser::send_queries(bool unicast) {
  const int out = query_fd_ >= 0 ? query_fd_ : fd_;
  if (out < 0) return;
  const Bytes q = build_query(
      {
          {kAirplayService, RecordType::kPtr},
          {kRaopService, RecordType::kPtr},
      },
      unicast);

  sockaddr_in dest{};
  dest.sin_family = AF_INET;
  dest.sin_addr.s_addr = inet_addr(kMdnsGroupV4);
  dest.sin_port = htons(kMdnsPort);

  const ssize_t n = ::sendto(out, q.data(), q.size(), 0,
                             reinterpret_cast<sockaddr*>(&dest), sizeof(dest));
  if (n < 0) RS_DEBUG("sendto: %s", strerror(errno));
}

// Asks every address on this subnet directly, instead of waiting to be told.
//
// Multicast is the whole premise of mDNS and it is not dependable on consumer
// Wi-Fi: an access point that does not relay multicast between its own bands,
// or between wired and wireless, leaves a receiver perfectly reachable by
// unicast yet never heard from. A HomePod on 2.4 GHz is invisible to a phone
// on 5 GHz for exactly this reason while answering a direct connection in 5 ms.
//
// RFC 6762 allows a one-shot query straight to a host's port 5353, and Apple
// receivers answer it. So we ask each address in turn. A /24 is 254 small
// packets -- a few kilobytes once per browse -- which is cheaper than the
// multicast traffic we already generate. Anything larger than a /24 is left
// alone: sweeping a /16 would be 65k packets and is nobody's idea of polite.
void MdnsBrowser::sweep_unicast() {
  if (send_if_.s_addr == 0 || send_mask_.s_addr == 0) return;

  const uint32_t mask = ntohl(send_mask_.s_addr);
  const uint32_t hosts = ~mask;
  if (hosts > 255) {
    RS_DEBUG("subnet wider than /24; skipping the unicast sweep");
    return;
  }

  const int out = query_fd_ >= 0 ? query_fd_ : fd_;
  if (out < 0) return;

  const Bytes q = build_query(
      {
          {kAirplayService, RecordType::kPtr},
          {kRaopService, RecordType::kPtr},
      },
      true);

  const uint32_t self = ntohl(send_if_.s_addr);
  const uint32_t network = self & mask;
  int sent = 0;
  for (uint32_t host = 1; host < hosts; ++host) {
    const uint32_t target = network | host;
    if (target == self) continue;

    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_addr.s_addr = htonl(target);
    dest.sin_port = htons(kMdnsPort);
    if (::sendto(out, q.data(), q.size(), 0,
                 reinterpret_cast<sockaddr*>(&dest), sizeof(dest)) >= 0) {
      ++sent;
    }
  }
  RS_INFO("unicast sweep: asked %d addresses on this subnet directly", sent);
}

void MdnsBrowser::send_address_queries() {
  std::vector<std::string> hosts;
  {
    std::lock_guard<std::mutex> lock(mu_);
    hosts.swap(pending_hosts_);
  }
  if (hosts.empty()) return;

  const int out = query_fd_ >= 0 ? query_fd_ : fd_;
  if (out < 0) return;

  sockaddr_in dest{};
  dest.sin_family = AF_INET;
  dest.sin_addr.s_addr = inet_addr(kMdnsGroupV4);
  dest.sin_port = htons(kMdnsPort);

  for (const auto& host : hosts) {
    // A first, then AAAA: merge_records prefers IPv4 when both answer, and
    // asking for both in one question would bind us to the order they arrive.
    const Bytes q = build_query(
        {
            {host, RecordType::kA},
            {host, RecordType::kAaaa},
        },
        true);
    const ssize_t n = ::sendto(out, q.data(), q.size(), 0,
                               reinterpret_cast<sockaddr*>(&dest), sizeof(dest));
    if (n < 0) {
      RS_DEBUG("address query for %s: %s", host.c_str(), strerror(errno));
    } else {
      RS_INFO("asking for the address of %s", host.c_str());
    }
  }
}

void MdnsBrowser::handle_packet(const uint8_t* data, size_t len) {
  auto msg = parse(data, len);
  if (!msg || !msg->is_response() || msg->answers.empty()) return;

  std::vector<airplay::Receiver> changed;
  Callback cb;
  {
    std::lock_guard<std::mutex> lock(mu_);
    // Snapshot so we can tell which entries actually moved.
    std::map<std::string, std::string> before;
    for (const auto& kv : receivers_) before[kv.first] = kv.second.describe();

    airplay::merge_records(msg->answers, receivers_);

    // An instance can answer with PTR/SRV/TXT and no A record: DNS-SD is
    // three lookups, and nothing obliges a responder to volunteer the third.
    // Queue the SRV target so the browse thread asks for it by name --
    // without that, such an instance is known, addressless, and silently
    // dropped forever. This is what hid the HomePod from discovery while it
    // answered a direct connection perfectly well.
    for (const auto& kv : receivers_) {
      if (kv.second.usable()) continue;
      const std::string& host = kv.second.hostname;
      if (host.empty()) continue;
      if (std::find(pending_hosts_.begin(), pending_hosts_.end(), host) ==
          pending_hosts_.end()) {
        pending_hosts_.push_back(host);
        RS_INFO("instance %s has no address; will resolve %s",
                kv.first.c_str(), host.c_str());
      }
    }

    for (const auto& kv : receivers_) {
      if (!kv.second.usable()) continue;
      auto it = before.find(kv.first);
      if (it == before.end() || it->second != kv.second.describe()) {
        changed.push_back(kv.second);
      }
    }
    cb = callback_;
  }

  if (!cb) return;
  const std::string self = send_if_.s_addr != 0 ? inet_ntoa(send_if_) : "";
  for (const auto& r : changed) {
    // Phones advertise AirPlay-ish services of their own, so the sweep finds
    // this device too. Reporting ourselves as a receiver is at best noise and
    // at worst a route the user can select that loops back here.
    if (!self.empty() && r.address == self) {
      RS_DEBUG("skipping %s: that is this device", r.address.c_str());
      continue;
    }
    RS_INFO("found %s", r.describe().c_str());
    cb(r);
  }
}

void MdnsBrowser::run() {
  // RFC 6762 asks for exponential backoff between repeated queries.
  int backoff_ms = 1000;
  auto next_query = std::chrono::steady_clock::now();
  std::vector<uint8_t> buf(kMaxPacket);
  bool first = true;

  while (running_.load()) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= next_query || query_requested_.exchange(false)) {
      // The QU (unicast-response) bit is set ONLY when we failed to get port
      // 5353, and this is the opposite of what it looks like it should be.
      //
      // SO_REUSEPORT load-balances *unicast* datagrams: the kernel hashes the
      // 4-tuple and hands the packet to exactly one socket in the group. With
      // the system responder sharing 5353, a unicast reply is therefore as
      // likely to go to mdnsd as to us -- and because the hash is over the
      // source address, it fails *consistently per device*. That is what hid
      // the HomePod while leaving other receivers visible.
      //
      // Multicast is delivered to every socket in the group that joined it,
      // so while we hold 5353 a multicast reply always reaches us. On an
      // ephemeral port the reverse holds: replies to 5353 are not ours to
      // receive, and only a unicast answer comes back.
      // A receiver that answers multicast is found within a second; the
      // sweep is for the ones that never answer it. Run it on the first
      // query and on each explicit refresh, not on the backed-off repeats,
      // which would turn a quiet fallback into a subnet scan every minute.
      const bool sweep = first || swept_once_ == false;
      send_queries(true);
      if (sweep) {
        sweep_unicast();
        swept_once_ = true;
      }
      first = false;
      next_query = now + std::chrono::milliseconds(backoff_ms);
      if (backoff_ms < 60000) backoff_ms *= 2;
    }

    // Resolve pending SRV targets promptly. The browse query backs off to a
    // minute between tries; an address we are already waiting on should not
    // inherit that delay, and this returns at once when nothing is queued.
    send_address_queries();

    // Both sockets carry answers: unicast replies arrive on the querier,
    // unprompted announcements on the 5353 listener.
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(fd_, &rfds);
    int maxfd = fd_;
    if (query_fd_ >= 0) {
      FD_SET(query_fd_, &rfds);
      if (query_fd_ > maxfd) maxfd = query_fd_;
    }
    timeval sel{};
    sel.tv_sec = 0;
    sel.tv_usec = 250000;
    const int ready = ::select(maxfd + 1, &rfds, nullptr, nullptr, &sel);
    if (ready < 0) {
      if (errno == EINTR) continue;
      set_error(std::string("select: ") + strerror(errno));
      break;
    }
    if (ready == 0) continue;

    for (int fd : {fd_, query_fd_}) {
      if (fd < 0 || !FD_ISSET(fd, &rfds)) continue;
      sockaddr_in from{};
      socklen_t from_len = sizeof(from);
      const ssize_t n = ::recvfrom(fd, buf.data(), buf.size(), 0,
                                   reinterpret_cast<sockaddr*>(&from),
                                   &from_len);
      if (n > 0) {
        handle_packet(buf.data(), static_cast<size_t>(n));
      } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK &&
                 errno != EINTR) {
        set_error(std::string("recvfrom: ") + strerror(errno));
        running_.store(false);
        break;
      }
    }
  }
}

bool MdnsBrowser::start() {
  if (running_.load()) return true;
  if (!open_socket()) return false;
  running_.store(true);
  thread_ = std::thread([this] { run(); });
  return true;
}

void MdnsBrowser::stop() {
  if (!running_.exchange(false)) return;
  if (thread_.joinable()) thread_.join();
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
  if (query_fd_ >= 0) {
    ::close(query_fd_);
    query_fd_ = -1;
  }
}

void MdnsBrowser::query_now() {
  swept_once_ = false;  // an explicit refresh sweeps again
  query_requested_.store(true);
}

std::vector<airplay::Receiver> MdnsBrowser::receivers() const {
  std::lock_guard<std::mutex> lock(mu_);
  return airplay::dedupe_by_public_key(receivers_);
}

std::vector<airplay::Receiver> MdnsBrowser::browse_once(
    std::chrono::milliseconds timeout) {
  MdnsBrowser b;
  if (!b.start()) return {};
  std::this_thread::sleep_for(timeout);
  auto out = b.receivers();
  b.stop();
  return out;
}

}  // namespace resonate::dnssd
