#include "core/audio/ring_buffer.h"

#include <algorithm>
#include <cstring>

namespace resonate::audio {
namespace {

size_t round_up_pow2(size_t n) {
  size_t p = 1;
  while (p < n) p <<= 1;
  return p;
}

}  // namespace

RingBuffer::RingBuffer(size_t capacity_frames, uint8_t channels)
    : capacity_(round_up_pow2(capacity_frames ? capacity_frames : 1)),
      mask_(capacity_ - 1),
      channels_(channels ? channels : 1),
      data_(capacity_ * channels_) {}

size_t RingBuffer::available_frames() const {
  const size_t w = write_pos_.load(std::memory_order_acquire);
  const size_t r = read_pos_.load(std::memory_order_acquire);
  return w - r;
}

size_t RingBuffer::free_frames() const { return capacity_ - available_frames(); }

size_t RingBuffer::write(const int16_t* samples, size_t frames) {
  const size_t space = free_frames();
  const size_t to_write = std::min(frames, space);
  if (to_write < frames) {
    dropped_.fetch_add(frames - to_write, std::memory_order_relaxed);
  }
  if (to_write == 0) return 0;

  const size_t w = write_pos_.load(std::memory_order_relaxed);
  const size_t start = w & mask_;
  const size_t first = std::min(to_write, capacity_ - start);

  std::memcpy(&data_[start * channels_], samples,
              first * channels_ * sizeof(int16_t));
  if (to_write > first) {
    std::memcpy(&data_[0], samples + first * channels_,
                (to_write - first) * channels_ * sizeof(int16_t));
  }

  write_pos_.store(w + to_write, std::memory_order_release);
  return to_write;
}

size_t RingBuffer::read(int16_t* out, size_t frames) {
  const size_t have = available_frames();
  const size_t to_read = std::min(frames, have);
  if (to_read == 0) return 0;

  const size_t r = read_pos_.load(std::memory_order_relaxed);
  const size_t start = r & mask_;
  const size_t first = std::min(to_read, capacity_ - start);

  std::memcpy(out, &data_[start * channels_],
              first * channels_ * sizeof(int16_t));
  if (to_read > first) {
    std::memcpy(out + first * channels_, &data_[0],
                (to_read - first) * channels_ * sizeof(int16_t));
  }

  read_pos_.store(r + to_read, std::memory_order_release);
  return to_read;
}

size_t RingBuffer::read_padded(int16_t* out, size_t frames) {
  const size_t got = read(out, frames);
  if (got < frames) {
    // Silence is the right filler: repeating the last frame produces a buzz
    // that is far more audible than a short gap.
    std::memset(out + got * channels_, 0,
                (frames - got) * channels_ * sizeof(int16_t));
    underruns_.fetch_add(1, std::memory_order_relaxed);
  }
  return got;
}

void RingBuffer::clear() {
  read_pos_.store(write_pos_.load(std::memory_order_acquire),
                  std::memory_order_release);
  underruns_.store(0, std::memory_order_relaxed);
  dropped_.store(0, std::memory_order_relaxed);
}

}  // namespace resonate::audio
