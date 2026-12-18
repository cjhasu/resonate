#define RS_LOG_TAG "mdns"

#include "core/airplay/dnssd/mdns_browser.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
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
  addr.sin_port = htons(kMdnsPort);
  if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
    // Port 5353 is often already held by a system responder. Fall back to an
    // ephemeral port: queries still work, we just miss unsolicited announces.
    RS_DEBUG("port 5353 busy (%s), using an ephemeral port", strerror(errno));
    addr.sin_port = 0;
    if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
      set_error(std::string("bind: ") + strerror(errno));
      ::close(fd_);
      fd_ = -1;
      return false;
    }
  }

  ip_mreq mreq{};
  mreq.imr_multiaddr.s_addr = inet_addr(kMdnsGroupV4);
  mreq.imr_interface.s_addr = htonl(INADDR_ANY);
  if (::setsockopt(fd_, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
    RS_DEBUG("IP_ADD_MEMBERSHIP: %s", strerror(errno));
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
      send_queries(first);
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
