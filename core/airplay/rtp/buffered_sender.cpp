#define RS_LOG_TAG "buffered"

#include "core/airplay/rtp/buffered_sender.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string.h>
#include <sys/socket.h>
#include <poll.h>
#include <fcntl.h>
#include <chrono>
#include <csignal>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#include <sys/time.h>
#include <unistd.h>

#include "core/airplay/crypto/primitives.h"
#include "core/util/log.h"

namespace resonate::rtp {

BufferedSender::BufferedSender() = default;
BufferedSender::~BufferedSender() { close(); }

void BufferedSender::configure(const Config& config) {
  config_ = config;
  timestamp_ = config.start_timestamp;
  counter_ = 0;
}

void BufferedSender::advance_for_test(const EncodedFrame& frame) {
  timestamp_ += frame.samples;
  ++counter_;
}

bool BufferedSender::connect(const Config& config) {
  close();
  config_ = config;
  timestamp_ = config.start_timestamp;
  counter_ = 0;

  if (config_.data_port == 0) {
    last_error_ = "no data port";
    return false;
  }

  fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd_ < 0) {
    last_error_ = std::string("socket: ") + strerror(errno);
    return false;
  }

  int yes = 1;
  // Audio frames are small and latency-sensitive; Nagle would coalesce
  // them into bursts.
  ::setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes));


  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(config_.data_port);
  if (inet_pton(AF_INET, config_.receiver_address.c_str(), &addr.sin_addr) != 1) {
    last_error_ = "bad receiver address";
    close();
    return false;
  }
  if (::connect(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
    last_error_ = std::string("connect: ") + strerror(errno);
    close();
    return false;
  }

  // Only now: a non-blocking socket would make connect() return
  // EINPROGRESS. SO_SNDTIMEO proved unreliable, so the send path drives
  // the socket non-blocking and enforces its own deadline with poll().
#ifdef SO_NOSIGPIPE
  // macOS: without this, a write to a socket the peer has closed kills the
  // process with SIGPIPE before any error can be reported.
  const int nosigpipe = 1;
  ::setsockopt(fd_, SOL_SOCKET, SO_NOSIGPIPE, &nosigpipe, sizeof(nosigpipe));
#endif
  const int flags = ::fcntl(fd_, F_GETFL, 0);
  ::fcntl(fd_, F_SETFL, flags | O_NONBLOCK);

  RS_INFO("buffered audio connected to %s:%u", config_.receiver_address.c_str(),
          config_.data_port);
  return true;
}

void BufferedSender::close() {
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
}

Bytes BufferedSender::build_frame(const EncodedFrame& frame,
                                  uint32_t timestamp) const {
  const uint32_t head = (config_.head_base + static_cast<uint32_t>(counter_)) &
                        0xFFFFFFu;

  Bytes body = frame.data;

  if (config_.keys.cipher == StreamCipher::kChaCha20Poly1305 &&
      config_.keys.key.size() == 32) {
    // Nonce: four zero bytes then the frame index, little-endian -- the
    // same construction the realtime path uses, and the value the receiver
    // reads back out of the 8-byte trailer.
    Bytes nonce(4, 0);
    for (int i = 0; i < 8; ++i) {
      nonce.push_back(static_cast<uint8_t>(counter_ >> (i * 8)));
    }

    Bytes aad;
    switch (config_.aad_mode) {
      case AadMode::kNone:
        break;
      case AadMode::kTimestampRate:
        put_be32(aad, timestamp);
        put_be32(aad, config_.sample_rate);
        break;
      case AadMode::kFrameHeader:
        put_be32(aad, static_cast<uint32_t>(kHeaderBytes + kHeadCounterBytes +
                                            frame.data.size() + kTagBytes +
                                            kTrailerBytes));
        put_be32(aad, 0);
        put_be32(aad, timestamp);
        put_be32(aad, config_.sample_rate);
        break;
      case AadMode::kHeadCounter:
        aad.push_back(static_cast<uint8_t>(head >> 16));
        aad.push_back(static_cast<uint8_t>(head >> 8));
        aad.push_back(static_cast<uint8_t>(head));
        break;
    }

    auto sealed =
        crypto::chacha20_poly1305_encrypt(config_.keys.key, nonce, aad, body);
    if (!sealed) return {};
    body = *sealed;
  }

  // [3B BE sequence][ciphertext][16B tag][8B LE frame index]
  Bytes payload;
  payload.push_back(static_cast<uint8_t>(head >> 16));
  payload.push_back(static_cast<uint8_t>(head >> 8));
  payload.push_back(static_cast<uint8_t>(head));
  put_bytes(payload, body);
  for (int i = 0; i < 8; ++i) {
    payload.push_back(static_cast<uint8_t>(counter_ >> (i * 8)));
  }

  Bytes out;
  put_be32(out, static_cast<uint32_t>(kHeaderBytes + payload.size()));
  put_be32(out, 0);
  put_be32(out, timestamp);
  put_be32(out, config_.sample_rate);
  put_bytes(out, payload);
  return out;
}

bool BufferedSender::send_frame(const EncodedFrame& frame) {
  if (fd_ < 0) {
    last_error_ = "not connected";
    return false;
  }

  if (frames_sent_.load() < 3) {
    RS_INFO("send_frame: entered, payload=%zu", frame.data.size());
  }
  const Bytes wire = build_frame(frame, timestamp_);
  if (frames_sent_.load() < 3) {
    RS_INFO("send_frame: built wire=%zu", wire.size());
  }
  if (wire.empty()) {
    last_error_ = "failed to build frame";
    return false;
  }

  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(send_timeout_ms_);
  size_t sent = 0;
  unsigned spins = 0;
  while (sent < wire.size()) {
    if (std::chrono::steady_clock::now() > deadline) {
      last_error_ = "send deadline exceeded after " +
                    std::to_string(sent) + "/" + std::to_string(wire.size()) +
                    " bytes (" + std::to_string(spins) + " retries)";
      return false;
    }
    ++spins;
    if (trace_) {
      RS_INFO("send_frame: wire=%zu sent=%zu spin=%u", wire.size(), sent, spins);
    }
    const ssize_t n = ::send(fd_, wire.data() + sent, wire.size() - sent, MSG_NOSIGNAL);
    if (n > 0) {
      sent += static_cast<size_t>(n);
      continue;
    }
    if (n == 0) {
      last_error_ = "receiver closed the connection";
      return false;
    }
    if (errno == EINTR) continue;
    if (errno == EPIPE || errno == ECONNRESET) {
      last_error_ = "receiver closed the connection after " +
                    std::to_string(bytes_sent_.load()) + " bytes / " +
                    std::to_string(frames_sent_.load()) + " frames";
      return false;
    }
    if (errno != EAGAIN && errno != EWOULDBLOCK) {
      last_error_ = std::string("send: ") + strerror(errno);
      return false;
    }

    // Buffer full. Wait for room, with a bounded deadline.
    pollfd pfd{};
    pfd.fd = fd_;
    pfd.events = POLLOUT;
    const int rc = ::poll(&pfd, 1, static_cast<int>(send_timeout_ms_));
    if (rc == 0) {
      last_error_ = "receiver stopped reading (" +
                    std::to_string(bytes_sent_.load()) +
                    " bytes accepted, then the socket buffer stayed full for " +
                    std::to_string(send_timeout_ms_) + " ms)";
      return false;
    }
    if (rc < 0) {
      if (errno == EINTR) continue;
      last_error_ = std::string("poll: ") + strerror(errno);
      return false;
    }
    if (pfd.revents & (POLLHUP | POLLERR)) {
      last_error_ = "receiver hung up";
      return false;
    }
  }

  timestamp_ += frame.samples;
  ++counter_;
  frames_sent_.fetch_add(1, std::memory_order_relaxed);
  bytes_sent_.fetch_add(wire.size(), std::memory_order_relaxed);
  return true;
}

size_t BufferedSender::poll_inbound(Bytes* out) {
  if (fd_ < 0) return 0;
  uint8_t buf[2048];
  const ssize_t n = ::recv(fd_, buf, sizeof(buf), MSG_DONTWAIT);
  if (n <= 0) return 0;
  if (out) out->insert(out->end(), buf, buf + n);
  return static_cast<size_t>(n);
}

}  // namespace resonate::rtp
