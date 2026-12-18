// Buffered audio (stream type 103) over TCP.
//
// This is what a real sender uses with a HomePod. The realtime path in
// rtp_sender/audio_streamer sends UDP packets the receiver never reads;
// a packet capture of macOS streaming to the same device showed 13.5 MB of
// TCP and not one UDP audio packet.
//
// Frame format, read off that capture and verified against every frame in
// it -- the declared length matches the actual frame size exactly:
//
//   [4B BE length, including this header]
//   [4B zero]
//   [4B BE timestamp]      steps by 1024 per frame (one AAC-LC frame)
//   [4B BE sample rate]    48000
//   [body]                 the encoded, encrypted audio
//
// The body layout was recovered from the same capture by per-byte entropy
// over 4000 frames (tools/frame_layout.py):
//
//   [3B BE counter]   byte0 constant, byte1 slow, byte2 fast -- a 24-bit
//                     sequence; equals a session base plus the frame index
//   [ciphertext]      uniform, ~7.95 bits/byte
//   [16B tag]         Poly1305
//   [8B LE counter]   frame index from 0; low 6 bytes zero, as a 64-bit
//                     little-endian value under 2^16 would be
//
// The receiver needs that trailing counter to recover the nonce. Omitting
// it is why an earlier version got one frame in and then was hung up on.
#pragma once

#include <atomic>
#include <cstdint>
#include <string>

#include "core/airplay/rtp/rtp_sender.h"
#include "core/util/bytes.h"

namespace resonate::rtp {

// One frame of encoded audio, as handed to the sender.
struct EncodedFrame {
  Bytes data;
  uint32_t samples = 1024;  // AAC-LC frame length
};

class BufferedSender {
 public:
  // Which bytes are authenticated alongside the payload. The capture
  // cannot reveal this -- the tag is opaque -- so the receiver is the
  // oracle: a wrong choice makes it drop the frame and close.
  enum class AadMode {
    kNone,            // no associated data
    kTimestampRate,   // [BE timestamp][BE sample rate]
    kFrameHeader,     // the whole 16-byte frame header
    kHeadCounter,     // the 3-byte BE sequence
  };

  struct Config {
    std::string receiver_address;
    uint16_t data_port = 0;
    uint32_t sample_rate = 48000;
    uint32_t start_timestamp = 0;
    StreamKeys keys;  // cipher kNone sends the frame unencrypted
    AadMode aad_mode = AadMode::kTimestampRate;
    // Base of the 24-bit sequence. A real sender starts it high; the
    // absolute value looks arbitrary, the increment is what matters.
    uint32_t head_base = 0;
  };

  BufferedSender();
  ~BufferedSender();

  BufferedSender(const BufferedSender&) = delete;
  BufferedSender& operator=(const BufferedSender&) = delete;

  // Opens the TCP connection to the receiver's data port.
  bool connect(const Config& config);
  void close();
  bool connected() const { return fd_ >= 0; }

  // Frames the encoded audio and writes it. Returns false on a write
  // error; the receiver closing the connection is reported that way too.
  bool send_frame(const EncodedFrame& frame);

  // Sets the config without opening a socket, so the framing can be
  // exercised on its own.
  void configure(const Config& config);

  // Builds a frame without sending.
  Bytes build_frame(const EncodedFrame& frame, uint32_t timestamp) const;

  // Advances the timestamp as if the frame had been sent.
  void advance_for_test(const EncodedFrame& frame);

  uint32_t next_timestamp() const { return timestamp_; }
  uint64_t frames_sent() const { return frames_sent_.load(); }
  uint64_t bytes_sent() const { return bytes_sent_.load(); }
  const std::string& last_error() const { return last_error_; }

  // Bytes the receiver has sent back on this connection, if any.
  size_t poll_inbound(Bytes* out);

  static constexpr size_t kHeaderBytes = 16;
  static constexpr size_t kHeadCounterBytes = 3;
  static constexpr size_t kTrailerBytes = 8;
  static constexpr size_t kTagBytes = 16;

  // How long to wait for the receiver to make room before giving up.
  // Logs every send() attempt, for diagnosing a stall.
  void set_trace(bool on) { trace_ = on; }

  void set_send_timeout_ms(unsigned ms) { send_timeout_ms_ = ms; }

 private:
  Config config_;
  int fd_ = -1;
  uint32_t timestamp_ = 0;
  uint64_t counter_ = 0;
  std::atomic<uint64_t> frames_sent_{0};
  std::atomic<uint64_t> bytes_sent_{0};
  std::string last_error_;
  unsigned send_timeout_ms_ = 1500;
  bool trace_ = false;
};

}  // namespace resonate::rtp
