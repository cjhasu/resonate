// ALAC encoder for the AirPlay audio stream.
//
// Scope: this emits valid, bit-exact-lossless ALAC using the format's
// uncompressed ("escape") frame type. Apple's own encoder falls back to the
// same frame type whenever its predictor fails to shrink a block, so this is
// a normal part of the bitstream rather than a special case a decoder has to
// tolerate.
//
// The trade-off is bitrate, not fidelity: ~1.4 Mbit/s for 44.1 kHz stereo
// versus roughly 0.7-0.9 for the compressed path. That is comfortably inside
// what Wi-Fi carries, and it keeps the first working version free of the Rice
// coder and adaptive predictor, which are where ALAC encoders normally go
// wrong. Adding the compressed path later changes only encode_frame(); the
// framing, magic cookie and packetization stay as they are.
#pragma once

#include <cstdint>
#include <vector>

#include "core/util/bytes.h"

namespace resonate::audio {

// AirPlay fixes the frame size at 352 samples per channel.
inline constexpr uint32_t kAirplayFramesPerPacket = 352;

struct AlacConfig {
  uint32_t frames_per_packet = kAirplayFramesPerPacket;
  uint32_t sample_rate = 44100;
  uint8_t channels = 2;
  uint8_t bit_depth = 16;
};

class AlacEncoder {
 public:
  explicit AlacEncoder(AlacConfig config = {});

  // Encodes one packet of interleaved signed 16-bit samples.
  // `samples` must hold frames * channels values; a short final packet is
  // allowed and is signalled in the frame header.
  Bytes encode_frame(const int16_t* samples, uint32_t frames) const;
  Bytes encode_frame(const std::vector<int16_t>& samples) const;

  // ALACSpecificConfig — 24 bytes, big-endian. Goes in the SDP/plist as the
  // codec configuration and in a CAF file's `kuki` chunk.
  Bytes magic_cookie() const;

  // Upper bound on an encoded packet, for buffer sizing.
  size_t max_packet_bytes() const;

  const AlacConfig& config() const { return config_; }

 private:
  AlacConfig config_;
};

// Minimal MSB-first bit writer. Exposed because the encoder's correctness is
// mostly this class's correctness, and it is worth testing directly.
class BitWriter {
 public:
  void write(uint32_t value, int bits);
  void write_signed(int32_t value, int bits);
  void align_to_byte();
  const Bytes& bytes() const { return out_; }
  size_t bit_count() const { return bit_count_; }

 private:
  Bytes out_;
  uint32_t accumulator_ = 0;
  int accumulated_bits_ = 0;
  size_t bit_count_ = 0;
};

}  // namespace resonate::audio
