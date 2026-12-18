// RTP packetization for the AirPlay audio stream.
//
// Each packet carries one ALAC frame (352 samples/channel), encrypted with
// the stream key negotiated at SETUP. Timestamps are in the receiver's
// timebase, so the PTP clock has to be synchronised before sending starts.
#pragma once

#include <cstdint>
#include <optional>

#include "core/airplay/rtp/ptp_clock.h"
#include "core/util/bytes.h"

namespace resonate::rtp {

// AirPlay payload types.
inline constexpr uint8_t kPayloadAudio = 0x60;         // 96
inline constexpr uint8_t kPayloadAudioResend = 0x56;   // 86
inline constexpr uint8_t kPayloadTimingRequest = 0x52; // 82
inline constexpr uint8_t kPayloadTimingReply = 0x53;   // 83
inline constexpr uint8_t kPayloadSync = 0x54;          // 84

struct RtpHeader {
  uint8_t version = 2;
  bool marker = false;
  uint8_t payload_type = kPayloadAudio;
  uint16_t sequence = 0;
  uint32_t timestamp = 0;
  uint32_t ssrc = 0;

  Bytes serialize() const;
  static std::optional<RtpHeader> parse(const uint8_t* data, size_t len);
};

// Which cipher the stream uses, as negotiated at SETUP.
enum class StreamCipher {
  kNone,
  kAesCtr,            // AirPlay 1 / RAOP
  kChaCha20Poly1305,  // AirPlay 2 buffered audio
};

struct StreamKeys {
  StreamCipher cipher = StreamCipher::kNone;
  Bytes key;  // the 32-byte `shk` sent in the stream SETUP
  Bytes iv;   // AES-CTR only
};

// Layout of an encrypted AirPlay 2 audio packet:
//
//   [12-byte RTP header][ciphertext][16-byte tag][8-byte LE counter]
//
// The counter is both the nonce (left-padded with four zero bytes) and the
// trailer, so the receiver can decrypt without tracking our state. The AAD
// is header bytes 4..11, i.e. the timestamp and SSRC, which binds the
// payload to its position in the stream.
inline constexpr size_t kAudioTrailerBytes = 16 + 8;

class RtpSender {
 public:
  RtpSender(uint32_t ssrc, StreamKeys keys);

  // Wraps one encoded ALAC frame into an RTP packet. `rtp_timestamp` counts
  // samples in the receiver's timebase.
  Bytes build_audio_packet(const Bytes& alac_frame, uint32_t rtp_timestamp,
                           bool marker = false);

  // Rebuilds a previously sent packet for a retransmit request.
  std::optional<Bytes> resend(uint16_t sequence) const;

  uint16_t next_sequence() const { return sequence_; }
  uint64_t packet_counter() const { return packet_counter_; }
  void set_packet_counter(uint64_t c) { packet_counter_ = c; }
  void set_sequence(uint16_t seq);

  // How many recent packets are retained for retransmission.
  void set_history_size(size_t packets);
  size_t history_size() const { return history_limit_; }

 private:
  Bytes encrypt_payload(const Bytes& plain, const Bytes& header,
                        uint64_t counter) const;

  uint32_t ssrc_;
  uint64_t packet_counter_ = 0;
  StreamKeys keys_;
  uint16_t sequence_ = 0;
  size_t history_limit_ = 1024;
  std::vector<std::pair<uint16_t, Bytes>> history_;
};

// Converts a wall position in the stream to an RTP timestamp.
inline uint32_t rtp_timestamp_for_frame(uint64_t frame_index,
                                        uint32_t start_timestamp) {
  return static_cast<uint32_t>(start_timestamp + frame_index);
}

}  // namespace resonate::rtp
