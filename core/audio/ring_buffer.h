// Single-producer / single-consumer audio ring buffer.
//
// The producer is whatever decodes or captures audio; the consumer is the RTP
// sender's pacing thread. Lock-free because the sender runs on a deadline and
// must never block behind a decoder.
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace resonate::audio {

class RingBuffer {
 public:
  // `capacity_frames` is rounded up to a power of two so the index wrap is a
  // mask rather than a modulo.
  RingBuffer(size_t capacity_frames, uint8_t channels);

  // Writes up to `frames`; returns how many were actually written. A short
  // write means the consumer has fallen behind.
  size_t write(const int16_t* samples, size_t frames);

  // Reads up to `frames`; returns how many were available.
  size_t read(int16_t* out, size_t frames);

  // Reads exactly `frames`, zero-filling any shortfall. Returns the number of
  // real frames; the difference is the underrun for this call.
  size_t read_padded(int16_t* out, size_t frames);

  size_t available_frames() const;
  size_t free_frames() const;
  size_t capacity_frames() const { return capacity_; }
  uint8_t channels() const { return channels_; }

  void clear();

  // Counts since construction or the last clear(), for diagnostics.
  uint64_t underruns() const { return underruns_.load(std::memory_order_relaxed); }
  uint64_t dropped_frames() const {
    return dropped_.load(std::memory_order_relaxed);
  }

 private:
  const size_t capacity_;
  const size_t mask_;
  const uint8_t channels_;
  std::vector<int16_t> data_;
  std::atomic<size_t> write_pos_{0};
  std::atomic<size_t> read_pos_{0};
  std::atomic<uint64_t> underruns_{0};
  std::atomic<uint64_t> dropped_{0};
};

}  // namespace resonate::audio
