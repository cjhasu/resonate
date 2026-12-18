#include "core/audio/alac_encoder.h"

namespace resonate::audio {
namespace {

// Bitstream element tags, from the ALAC format.
constexpr uint32_t kIdSce = 0;  // single channel element (mono)
constexpr uint32_t kIdCpe = 1;  // channel pair element (stereo)
constexpr uint32_t kIdEnd = 7;  // end of frame

}  // namespace

void BitWriter::write(uint32_t value, int bits) {
  if (bits <= 0) return;
  if (bits < 32) value &= (1u << bits) - 1;
  bit_count_ += static_cast<size_t>(bits);

  while (bits > 0) {
    const int space = 32 - accumulated_bits_;
    const int take = bits < space ? bits : space;
    const uint32_t chunk = value >> (bits - take);
    accumulator_ = (accumulator_ << take) |
                   (take == 32 ? chunk : (chunk & ((1u << take) - 1)));
    accumulated_bits_ += take;
    bits -= take;

    while (accumulated_bits_ >= 8) {
      const int shift = accumulated_bits_ - 8;
      out_.push_back(static_cast<uint8_t>(accumulator_ >> shift));
      accumulated_bits_ -= 8;
      if (accumulated_bits_ > 0) {
        accumulator_ &= (1u << accumulated_bits_) - 1;
      } else {
        accumulator_ = 0;
      }
    }
  }
}

void BitWriter::write_signed(int32_t value, int bits) {
  write(static_cast<uint32_t>(value), bits);
}

void BitWriter::align_to_byte() {
  if (accumulated_bits_ == 0) return;
  const int pad = 8 - accumulated_bits_;
  write(0, pad);
}

AlacEncoder::AlacEncoder(AlacConfig config) : config_(config) {}

size_t AlacEncoder::max_packet_bytes() const {
  // Header plus raw samples plus the trailing element tag and padding.
  return 16 + static_cast<size_t>(config_.frames_per_packet) *
                  config_.channels * (config_.bit_depth / 8) +
         8;
}

Bytes AlacEncoder::encode_frame(const std::vector<int16_t>& samples) const {
  const uint32_t frames =
      static_cast<uint32_t>(samples.size()) / config_.channels;
  return encode_frame(samples.data(), frames);
}

Bytes AlacEncoder::encode_frame(const int16_t* samples, uint32_t frames) const {
  BitWriter bw;

  // A packet shorter than the configured frame size must carry its length.
  const bool partial = frames != config_.frames_per_packet;

  bw.write(config_.channels == 2 ? kIdCpe : kIdSce, 3);
  bw.write(0, 4);   // element instance tag
  bw.write(0, 12);  // unused header bits, must be zero

  // headerByte: partialFrame(1) | bytesShifted(2) | escapeFlag(1)
  const uint32_t header = (partial ? 1u : 0u) << 3 | 0u << 1 | 1u;
  bw.write(header, 4);

  if (partial) bw.write(frames, 32);

  // Escape frame: raw interleaved samples at the configured bit depth.
  const uint32_t total = frames * config_.channels;
  for (uint32_t i = 0; i < total; ++i) {
    bw.write_signed(samples[i], config_.bit_depth);
  }

  bw.write(kIdEnd, 3);
  bw.align_to_byte();
  return bw.bytes();
}

Bytes AlacEncoder::magic_cookie() const {
  // ALACSpecificConfig, 24 bytes big-endian.
  Bytes out;
  put_be32(out, config_.frames_per_packet);
  put_u8(out, 0);                    // compatibleVersion
  put_u8(out, config_.bit_depth);    // bitDepth
  put_u8(out, 40);                   // pb  — rice history multiplier
  put_u8(out, 10);                   // mb  — rice initial history
  put_u8(out, 14);                   // kb  — rice k modifier
  put_u8(out, config_.channels);     // numChannels
  put_be16(out, 255);                // maxRun
  put_be32(out, static_cast<uint32_t>(max_packet_bytes()));  // maxFrameBytes
  // avgBitRate 0 means "not known", which every decoder accepts.
  put_be32(out, 0);
  put_be32(out, config_.sample_rate);
  return out;
}

}  // namespace resonate::audio
