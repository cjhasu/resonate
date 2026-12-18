#define RS_LOG_TAG "stream"

#include "core/airplay/rtp/audio_streamer.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <chrono>
#include <cstdlib>
#include <vector>

#include "core/airplay/crypto/primitives.h"
#include "core/util/log.h"

namespace resonate::rtp {
namespace {

// RTP timestamps count samples; NTP timestamps are 1900-epoch fixed point.
constexpr uint64_t kNtpEpochOffset = 2208988800ull;

uint64_t ntp_now() {
  timeval tv{};
  gettimeofday(&tv, nullptr);
  const uint64_t seconds = static_cast<uint64_t>(tv.tv_sec) + kNtpEpochOffset;
  const uint64_t fraction =
      (static_cast<uint64_t>(tv.tv_usec) << 32) / 1000000ull;
  return seconds << 32 | fraction;
}

int bind_udp(uint16_t* out_port) {
  const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return -1;

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = 0;  // ephemeral: PTP's 319/320 would need root
  if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
    ::close(fd);
    return -1;
  }

  sockaddr_in bound{};
  socklen_t len = sizeof(bound);
  if (::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len) == 0) {
    *out_port = ntohs(bound.sin_port);
  }

  timeval tv{};
  tv.tv_usec = 200000;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  return fd;
}

// PTP's primary multicast group, and its two well-known ports.
constexpr char kPtpMulticast[] = "224.0.1.129";

int bind_fixed_udp(uint16_t port, const std::string& local_address,
                   std::string* error) {
  const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    *error = std::string("socket: ") + strerror(errno);
    return -1;
  }

  int yes = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
#ifdef SO_REUSEPORT
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &yes, sizeof(yes));
#endif

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(port);
  if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
    *error = "could not bind UDP port " + std::to_string(port) + ": " +
             strerror(errno);
    ::close(fd);
    return -1;
  }

  in_addr iface{};
  iface.s_addr = htonl(INADDR_ANY);
  if (!local_address.empty()) {
    inet_pton(AF_INET, local_address.c_str(), &iface);
    // Pin both the join and the send side to this interface.
    ::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &iface, sizeof(iface));
  }

  ip_mreq mreq{};
  mreq.imr_multiaddr.s_addr = inet_addr(kPtpMulticast);
  mreq.imr_interface = iface;
  ::setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));

  const unsigned char ttl = 1;
  ::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));

  timeval tv{};
  tv.tv_usec = 200000;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  return fd;
}

}  // namespace

AudioStreamer::AudioStreamer() = default;
AudioStreamer::~AudioStreamer() { stop(); }

bool AudioStreamer::bind_local() {
  timing_fd_ = bind_udp(&timing_port_);
  control_fd_ = bind_udp(&control_port_);
  data_fd_ = bind_udp(&data_port_);
  if (timing_fd_ < 0 || control_fd_ < 0 || data_fd_ < 0) {
    last_error_ = std::string("bind: ") + strerror(errno);
    return false;
  }
  RS_INFO("local ports timing=%u control=%u data=%u", timing_port_,
          control_port_, data_port_);
  return true;
}

namespace {

// "02:00:00:00:00:01" -> EUI-64 clock identity 02 00 00 FF FE 00 00 01
Bytes clock_identity_from_mac(const std::string& mac) {
  Bytes octets;
  size_t pos = 0;
  while (pos < mac.size() && octets.size() < 6) {
    const size_t colon = mac.find(':', pos);
    const std::string part =
        mac.substr(pos, colon == std::string::npos ? std::string::npos
                                                   : colon - pos);
    octets.push_back(static_cast<uint8_t>(strtoul(part.c_str(), nullptr, 16)));
    if (colon == std::string::npos) break;
    pos = colon + 1;
  }
  if (octets.size() != 6) return {};

  Bytes id;
  id.insert(id.end(), octets.begin(), octets.begin() + 3);
  id.push_back(0xFF);
  id.push_back(0xFE);
  id.insert(id.end(), octets.begin() + 3, octets.end());
  return id;
}

}  // namespace

bool AudioStreamer::bind_ptp(const std::string& local_address,
                             const std::string& device_mac) {
  if (ptp_event_fd_ >= 0) return true;
  std::string err;
  ptp_local_address_ = local_address;
  ptp_event_fd_ = bind_fixed_udp(kPtpEventPort, local_address, &err);
  if (ptp_event_fd_ < 0) {
    // 319 and 320 are below 1024, so an unprivileged process cannot have
    // them. Say that rather than leaving the caller with EACCES.
    last_error_ = err + (errno == EACCES || errno == EPERM
                             ? " (PTP needs ports 319/320; run with sudo)"
                             : "");
    return false;
  }
  ptp_general_fd_ = bind_fixed_udp(kPtpGeneralPort, local_address, &err);
  if (ptp_general_fd_ < 0) {
    last_error_ = err;
    ::close(ptp_event_fd_);
    ptp_event_fd_ = -1;
    return false;
  }
  ptp_clock_identity_ = clock_identity_from_mac(device_mac);
  if (ptp_clock_identity_.size() != 8) {
    // No usable MAC: fall back to random, but say so -- the receiver may
    // not accept us as a timing peer.
    ptp_clock_identity_ = crypto::random_bytes(8);
    ptp_clock_identity_[3] = 0xFF;
    ptp_clock_identity_[4] = 0xFE;
    RS_WARN("PTP clock identity is random, not derived from the device MAC");
  }
  RS_INFO("PTP grandmaster on %u/%u", kPtpEventPort, kPtpGeneralPort);
  return true;
}

bool AudioStreamer::ptp_synchronised() const { return clock_.synchronised(); }
bool AudioStreamer::ptp_has_offset() const { return clock_.has_offset(); }

uint64_t AudioStreamer::to_master_now() const {
  return clock_.to_master(PtpClock::now_ns());
}
int64_t AudioStreamer::ptp_offset_ns() const { return clock_.offset_ns(); }
uint32_t AudioStreamer::ptp_sync_samples() const { return clock_.samples(); }

std::string AudioStreamer::ptp_master_identity() const {
  std::lock_guard<std::mutex> lock(ptp_mu_);
  return ptp_master_id_.empty() ? std::string() : hex(ptp_master_id_, false);
}

void AudioStreamer::ptp_loop() {
  // Proper BMCA, in miniature: listen before speaking. If another clock is
  // already announcing itself -- which a HomePod leading a group does --
  // slave to it. Otherwise take the grandmaster role ourselves.
  PtpMasterConfig cfg;
  cfg.clock_identity = ptp_clock_identity_;

  sockaddr_in event_dest{};
  event_dest.sin_family = AF_INET;
  event_dest.sin_addr.s_addr = inet_addr(kPtpMulticast);
  event_dest.sin_port = htons(kPtpEventPort);
  sockaddr_in general_dest = event_dest;
  general_dest.sin_port = htons(kPtpGeneralPort);

  sockaddr_in peer_event{};
  peer_event.sin_family = AF_INET;
  peer_event.sin_port = htons(kPtpEventPort);
  const bool have_peer =
      !config_.receiver_address.empty() &&
      inet_pton(AF_INET, config_.receiver_address.c_str(),
                &peer_event.sin_addr) == 1;
  sockaddr_in peer_general = peer_event;
  peer_general.sin_port = htons(kPtpGeneralPort);

  // Unicast to the peer only. A real AirPlay session carries no multicast
  // PTP whatsoever, and the unicast flag is set in every message.
  auto send_to = [&](int fd, const Bytes& msg, const sockaddr_in& dest) {
    if (!have_peer) return;
    const sockaddr_in& peer =
        dest.sin_port == htons(kPtpEventPort) ? peer_event : peer_general;
    ::sendto(fd, msg.data(), msg.size(), 0,
             reinterpret_cast<const sockaddr*>(&peer), sizeof(peer));
  };

  // Listen-only window before deciding the role.
  const auto decide_at =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
  bool decided = false;

  uint16_t announce_seq = 0, sync_seq = 0, delay_seq = 0;
  auto next_announce = std::chrono::steady_clock::now();
  auto next_sync = next_announce;
  auto next_delay_req = next_announce;
  uint8_t buf[256];

  while (running_.load()) {
    const auto now = std::chrono::steady_clock::now();

    if (!decided && now >= decide_at) {
      decided = true;
      std::lock_guard<std::mutex> lock(ptp_mu_);
      ptp_slave_.store(!ptp_master_id_.empty());
      RS_INFO("PTP role: %s%s", ptp_slave_.load() ? "slave to " : "master",
              ptp_slave_.load() ? hex(ptp_master_id_, false).c_str() : "");
    }

    for (int fd : {ptp_event_fd_, ptp_general_fd_}) {
      if (fd < 0) continue;
      // Drain every queued packet so Sync/Follow_Up/Delay_Resp timestamps
      // are not delayed across loop iterations.
      for (;;) {
        sockaddr_in from{};
        socklen_t from_len = sizeof(from);
        const ssize_t n = ::recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT,
                                     reinterpret_cast<sockaddr*>(&from),
                                     &from_len);
        if (n <= 0) break;
        const uint64_t local_rx = PtpClock::now_ns();

        auto msg = parse_ptp(buf, static_cast<size_t>(n));
        if (!msg) continue;
        ptp_packets_seen_.fetch_add(1, std::memory_order_relaxed);
        if (msg->header.clock_identity == ptp_clock_identity_) continue;

        switch (msg->header.type) {
          case PtpMessageType::kAnnounce:
          case PtpMessageType::kSync: {
            {
              std::lock_guard<std::mutex> lock(ptp_mu_);
              if (ptp_master_id_.empty()) ptp_master_id_ = msg->header.clock_identity;
            }
            if (msg->header.type == PtpMessageType::kSync && ptp_slave_.load()) {
              clock_.on_sync(local_rx, msg->header.sequence_id);
              if (!msg->header.two_step() && msg->timestamp_ns) {
                clock_.on_follow_up(*msg->timestamp_ns, msg->header.sequence_id);
              }
            }
            break;
          }
          case PtpMessageType::kFollowUp:
            if (ptp_slave_.load() && msg->timestamp_ns) {
              clock_.on_follow_up(*msg->timestamp_ns, msg->header.sequence_id);
            }
            break;
          case PtpMessageType::kDelayResp:
            if (ptp_slave_.load() && msg->timestamp_ns &&
                (msg->requesting_clock_identity.empty() ||
                 msg->requesting_clock_identity == ptp_clock_identity_)) {
              clock_.on_delay_resp(*msg->timestamp_ns, msg->header.sequence_id);
            }
            break;
          case PtpMessageType::kDelayReq:
            if (decided && !ptp_slave_.load()) {
              send_to(ptp_general_fd_,
                      build_delay_resp(cfg, msg->header.sequence_id, local_rx,
                                       msg->header.clock_identity,
                                       msg->header.port_number),
                      general_dest);
              ptp_delay_reqs_.fetch_add(1, std::memory_order_relaxed);
            }
            break;
          default:
            break;
        }
      }
    }

    if (decided && !ptp_slave_.load()) {
      // Only the elected grandmaster sends Announce/Sync/Follow_Up; once we
      // slave to the HomePod, broadcasting raw local CLOCK_MONOTONIC conflicts
      // with the master clock (matches macos-sender.pcap).
      if (now >= next_announce) {
        send_to(ptp_general_fd_,
                build_announce(cfg, announce_seq++, PtpClock::now_ns()),
                general_dest);
        next_announce = now + std::chrono::seconds(1);
      }
      if (now >= next_sync) {
        const uint16_t seq = sync_seq++;
        send_to(ptp_event_fd_, build_sync(cfg, seq), event_dest);
        send_to(ptp_general_fd_, build_follow_up(cfg, seq, PtpClock::now_ns()),
                general_dest);
        ptp_syncs_sent_.fetch_add(1, std::memory_order_relaxed);
        next_sync = now + std::chrono::milliseconds(125);
      }
    }

    if (decided && ptp_slave_.load()) {
      if (now >= next_delay_req) {
        const Bytes req =
            build_delay_req(ptp_clock_identity_, cfg.port_number, ++delay_seq);
        clock_.on_delay_req_sent(PtpClock::now_ns(), delay_seq);
        send_to(ptp_event_fd_, req, event_dest);
        next_delay_req = now + std::chrono::seconds(1);
      }
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
}

bool AudioStreamer::start_timing_responder() {
  if (timing_fd_ < 0) {
    last_error_ = "timing port is not bound";
    return false;
  }
  if (timing_thread_.joinable()) return true;  // already serving
  // NOT running_: start() begins with `if (running_) return true`, so setting
  // it here made start() a no-op -- no sender, no audio thread, and a FLUSH
  // advertising seq=0 rtptime=0.
  timing_running_.store(true);
  timing_thread_ = std::thread([this] { timing_loop(); });
  RS_INFO("NTP timing responder live on port %u", timing_port_);
  return true;
}

bool AudioStreamer::start(const Config& config) {
  if (running_.load()) return true;
  config_ = config;

  if (timing_fd_ < 0 && !bind_local()) return false;
  if (config_.receiver_data_port == 0) {
    last_error_ = "receiver data port not set";
    return false;
  }

  audio::AlacConfig alac;
  alac.sample_rate = config_.sample_rate;
  alac.channels = config_.channels;
  alac.frames_per_packet = config_.frames_per_packet;
  encoder_ = std::make_unique<audio::AlacEncoder>(alac);

  // Two seconds of slack: enough to absorb a scheduling hiccup without
  // adding meaningful latency on top of the receiver's own buffer.
  ring_ = std::make_unique<audio::RingBuffer>(config_.sample_rate * 2,
                                              config_.channels);

  const uint32_t ssrc =
      config_.ssrc ? config_.ssrc
                   : *reinterpret_cast<const uint32_t*>(
                         crypto::random_bytes(4).data());
  sender_ = std::make_unique<RtpSender>(ssrc, config_.keys);

  // Starting at a random point is what every RTP sender does; it also
  // makes a stale packet from a previous session obvious.
  const Bytes seed = crypto::random_bytes(6);
  start_sequence_ = static_cast<uint16_t>(seed[0] << 8 | seed[1]);
  // The RTP sequence starts random, but the timestamp does NOT. A sender
  // that plays to this receiver starts at 66150 -- 1.5 s at 44.1 kHz, equal
  // to the latency it then reports in every sync packet -- so the first
  // sync says "buffered up to 0" rather than up to some random point in a
  // 32-bit space. A random start leaves the receiver's buffer arithmetic
  // referring to a position it has never been given audio for.
  start_timestamp_ = config_.latency_frames;
  sender_->set_sequence(start_sequence_);

  running_.store(true);
  if (config_.use_ptp && ptp_event_fd_ >= 0) {
    ptp_thread_ = std::thread([this] { ptp_loop(); });
  }
  // The responder may already own this thread.
  if (!timing_thread_.joinable()) {
    timing_thread_ = std::thread([this] { timing_loop(); });
  }
  control_thread_ = std::thread([this] { control_loop(); });
  pacing_thread_ = std::thread([this] { pacing_loop(); });
  return true;
}

void AudioStreamer::stop() {
  if (!running_.exchange(false)) return;
  if (pacing_thread_.joinable()) pacing_thread_.join();
  timing_running_.store(false);
  if (timing_thread_.joinable()) timing_thread_.join();
  if (control_thread_.joinable()) control_thread_.join();
  if (ptp_thread_.joinable()) ptp_thread_.join();
  for (int* fd : {&timing_fd_, &control_fd_, &data_fd_, &ptp_event_fd_,
                  &ptp_general_fd_}) {
    if (*fd >= 0) {
      ::close(*fd);
      *fd = -1;
    }
  }
}

size_t AudioStreamer::push(const int16_t* samples, size_t frames) {
  return ring_ ? ring_->write(samples, frames) : 0;
}

uint64_t AudioStreamer::underruns() const {
  return ring_ ? ring_->underruns() : 0;
}

void AudioStreamer::drain(std::chrono::milliseconds timeout) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (running_.load() && ring_ && ring_->available_frames() > 0 &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
}

bool AudioStreamer::send_packet(const Bytes& packet) {
  sockaddr_in dest{};
  dest.sin_family = AF_INET;
  dest.sin_port = htons(config_.receiver_data_port);
  if (inet_pton(AF_INET, config_.receiver_address.c_str(), &dest.sin_addr) != 1) {
    return false;
  }
  const ssize_t n = ::sendto(data_fd_, packet.data(), packet.size(), 0,
                             reinterpret_cast<sockaddr*>(&dest), sizeof(dest));
  return n == static_cast<ssize_t>(packet.size());
}

void AudioStreamer::begin_playback() { playing_.store(true); }

void AudioStreamer::send_sync_packet(uint32_t rtp_now, bool first) {
  if (control_fd_ < 0 || config_.receiver_control_port == 0) return;

  // This is the packet that makes playback possible: it states that RTP
  // timestamp `rtp_now` corresponds to this instant on the master clock.
  // Without it the receiver has a stream of timestamps with no idea when
  // any of them is due, so it discards everything.
  // Use the same clock epoch advertised to the receiver: PTP master time when
  // slaved/using PTP, or 1900-epoch NTP wall clock (matching timing_loop()) in
  // NTP mode. Mixing CLOCK_MONOTONIC with NTP puts sync 127+ years off.
  uint64_t sync_ntp = 0;
  if (config_.use_ptp && !config_.sync_wall_clock) {
    const uint64_t master_ns =
        clock_.has_offset() ? clock_.to_master(PtpClock::now_ns())
                            : PtpClock::now_ns();
    const uint64_t seconds = master_ns / 1000000000ull;
    const uint64_t fraction =
        ((master_ns % 1000000000ull) << 32) / 1000000000ull;
    sync_ntp = seconds << 32 | fraction;
  } else {
    sync_ntp = ntp_now();
  }

  Bytes pkt;
  // 0x90 on the first packet marks the start of the stream.
  put_u8(pkt, first ? 0x90 : 0x80);
  put_u8(pkt, 0x80 | kPayloadSync);
  put_be16(pkt, 0x0007);
  // "now minus the latency window": when the receiver should already have
  // buffered up to.
  put_be32(pkt, rtp_now - config_.latency_frames);
  put_be64(pkt, sync_ntp);
  put_be32(pkt, rtp_now);

  sockaddr_in dest{};
  dest.sin_family = AF_INET;
  dest.sin_port = htons(config_.receiver_control_port);
  if (inet_pton(AF_INET, config_.receiver_address.c_str(), &dest.sin_addr) != 1) {
    return;
  }
  if (first) {
    RS_INFO("sync[0] dest=%s:%u rtp=%u delayed=%u ntp=0x%016llx (ptp=%d has_offset=%d)",
            config_.receiver_address.c_str(), config_.receiver_control_port,
            rtp_now, rtp_now - config_.latency_frames,
            static_cast<unsigned long long>(sync_ntp), config_.use_ptp ? 1 : 0,
            clock_.has_offset() ? 1 : 0);
  }
  ::sendto(control_fd_, pkt.data(), pkt.size(), 0,
           reinterpret_cast<sockaddr*>(&dest), sizeof(dest));
  sync_packets_.fetch_add(1, std::memory_order_relaxed);
}

void AudioStreamer::pacing_loop() {
  // Wait for RECORD. Pacing against an empty ring before the receiver is
  // listening only burns the buffer and counts underruns.
  while (running_.load() && !playing_.load()) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  if (!running_.load()) return;

  const uint32_t spf = config_.frames_per_packet;
  const auto packet_period = std::chrono::nanoseconds(
      1000000000ull * spf / config_.sample_rate);

  std::vector<int16_t> pcm(spf * config_.channels);
  uint64_t packet_index = 0;
  const auto started = std::chrono::steady_clock::now();
  auto next_sync = started;

  while (running_.load()) {
    // Absolute scheduling against the start time, so a late packet does not
    // push every later one back. Drift would otherwise accumulate into an
    // audible gap within a minute or two.
    using rep = std::chrono::steady_clock::duration::rep;
    const auto due = started + packet_period * static_cast<rep>(packet_index);
    const auto now = std::chrono::steady_clock::now();
    if (now < due) {
      std::this_thread::sleep_for(due - now);
    }

    const uint32_t rtp_now =
        start_timestamp_ + static_cast<uint32_t>(packet_index * spf);

    // Re-anchor regularly: once at the start, then every second, so the
    // receiver can correct for drift between the two clocks.
    if (std::chrono::steady_clock::now() >= next_sync) {
      send_sync_packet(rtp_now, packet_index == 0);
      next_sync = std::chrono::steady_clock::now() + std::chrono::seconds(1);
    }

    ring_->read_padded(pcm.data(), spf);

    Bytes frame;
    if (config_.raw_pcm) {
      // Big-endian signed 16-bit, interleaved: the byte order AirPlay uses
      // for raw samples, same as inside an ALAC escape frame.
      frame.reserve(static_cast<size_t>(spf) * config_.channels * 2);
      for (size_t i = 0; i < pcm.size(); ++i) {
        const uint16_t v = static_cast<uint16_t>(pcm[i]);
        frame.push_back(static_cast<uint8_t>(v >> 8));
        frame.push_back(static_cast<uint8_t>(v));
      }
    } else {
      frame = encoder_->encode_frame(pcm.data(), spf);
    }
    const Bytes packet = sender_->build_audio_packet(frame, rtp_now,
                                                     packet_index == 0);
    if (packet_index == 0 && !packet.empty()) {
      RS_INFO("audio[0] dest=%s:%u len=%zu head=%s tail=%s",
              config_.receiver_address.c_str(), config_.receiver_data_port,
              packet.size(),
              hex(Bytes(packet.begin(),
                        packet.begin() + std::min<size_t>(12, packet.size())),
                  false)
                  .c_str(),
              hex(Bytes(packet.end() - std::min<size_t>(8, packet.size()),
                        packet.end()),
                  false)
                  .c_str());
    }
    if (!packet.empty() && send_packet(packet)) {
      packets_sent_.fetch_add(1, std::memory_order_relaxed);
    }
    ++packet_index;
  }
}

std::string AudioStreamer::control_activity() const {
  std::lock_guard<std::mutex> lock(control_mu_);
  if (control_types_.empty()) return "nothing";
  std::string out;
  for (const auto& kv : control_types_) {
    if (!out.empty()) out += ", ";
    const char* name = "?";
    switch (kv.first) {
      case kPayloadAudio:         name = "audio"; break;
      case kPayloadAudioResend:   name = "resend-request"; break;
      case kPayloadTimingRequest: name = "timing-request"; break;
      case kPayloadSync:          name = "sync"; break;
      case 0x55:                  name = "retransmit-request"; break;
      default: break;
    }
    out += std::string(name) + "(0x" +
           hex(reinterpret_cast<const uint8_t*>(&kv.first), 1, false) + ")x" +
           std::to_string(kv.second);
  }
  return out;
}

void AudioStreamer::control_loop() {
  // Watch both the control and data sockets. Whatever the receiver sends
  // back is the only direct evidence of whether it is reading our stream.
  uint8_t buf[2048];
  while (running_.load()) {
    bool idle = true;
    for (int fd : {control_fd_, data_fd_}) {
      if (fd < 0) continue;
      sockaddr_in from{};
      socklen_t from_len = sizeof(from);
      const ssize_t n = ::recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT,
                                   reinterpret_cast<sockaddr*>(&from),
                                   &from_len);
      if (n < 2) continue;
      idle = false;
      control_rx_.fetch_add(1, std::memory_order_relaxed);
      const int payload_type = buf[1] & 0x7f;
      {
        std::lock_guard<std::mutex> lock(control_mu_);
        ++control_types_[payload_type];
      }
      RS_DEBUG("control rx: %zd bytes, payload type 0x%02x", n, payload_type);
    }
    if (idle) std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
}

void AudioStreamer::timing_loop() {
  // The receiver asks us for the time; we answer with our clock. Without
  // this it has nothing to schedule playback against and stays silent.
  uint8_t buf[256];
  while (running_.load() || timing_running_.load()) {
    sockaddr_in from{};
    socklen_t from_len = sizeof(from);
    const ssize_t n = ::recvfrom(timing_fd_, buf, sizeof(buf), 0,
                                 reinterpret_cast<sockaddr*>(&from), &from_len);
    if (n < 12) continue;

    const uint8_t payload_type = buf[1] & 0x7f;
    if (payload_type != kPayloadTimingRequest) continue;

    const uint64_t received = ntp_now();

    Bytes reply;
    put_u8(reply, 0x80);
    put_u8(reply, 0x80 | kPayloadTimingReply);
    put_be16(reply, 0x0007);
    put_be32(reply, 0);
    // Echo the request's origin timestamp back, then our receive and
    // transmit times, exactly as an NTP server would.
    put_bytes(reply, buf + 24, 8);
    put_be64(reply, received);
    put_be64(reply, ntp_now());

    ::sendto(timing_fd_, reply.data(), reply.size(), 0,
             reinterpret_cast<sockaddr*>(&from), from_len);
    timing_replies_.fetch_add(1, std::memory_order_relaxed);
  }
}

}  // namespace resonate::rtp
