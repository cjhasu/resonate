#define RS_LOG_TAG "mdns"

#include "core/airplay/dnssd/mdns_browser.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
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
        if (send_if_.s_addr == 0) send_if_ = sin->sin_addr;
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
  return true;
}

void MdnsBrowser::send_queries(bool unicast) {
  if (fd_ < 0) return;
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

  const ssize_t n = ::sendto(fd_, q.data(), q.size(), 0,
                             reinterpret_cast<sockaddr*>(&dest), sizeof(dest));
  if (n < 0) RS_DEBUG("sendto: %s", strerror(errno));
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
  for (const auto& r : changed) {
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
      // Always set the QU bit, not just on the first query. Sharing port
      // 5353 with the system responder via SO_REUSEPORT means the kernel
      // hands each inbound multicast packet to only one socket, and that is
      // usually mDNSResponder -- so a multicast reply may never reach us.
      // A unicast reply is addressed to this socket and always does.
      (void)first;
      send_queries(true);
      first = false;
      next_query = now + std::chrono::milliseconds(backoff_ms);
      if (backoff_ms < 60000) backoff_ms *= 2;
    }

    sockaddr_in from{};
    socklen_t from_len = sizeof(from);
    const ssize_t n = ::recvfrom(fd_, buf.data(), buf.size(), 0,
                                 reinterpret_cast<sockaddr*>(&from), &from_len);
    if (n > 0) {
      handle_packet(buf.data(), static_cast<size_t>(n));
    } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK &&
               errno != EINTR) {
      set_error(std::string("recvfrom: ") + strerror(errno));
      break;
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
}

void MdnsBrowser::query_now() { query_requested_.store(true); }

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
