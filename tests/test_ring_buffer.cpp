#include <atomic>
#include <thread>
#include <vector>

#include "core/audio/ring_buffer.h"
#include "tests/test_harness.h"

using namespace resonate::audio;

TEST("ring/capacity rounds up to a power of two") {
  RingBuffer rb(1000, 2);
  CHECK_EQ(rb.capacity_frames(), 1024u);
  CHECK_EQ(rb.available_frames(), 0u);
  CHECK_EQ(rb.free_frames(), 1024u);
}

TEST("ring/write then read returns the same frames") {
  RingBuffer rb(64, 2);
  std::vector<int16_t> in{1, 2, 3, 4, 5, 6};
  CHECK_EQ(rb.write(in.data(), 3), 3u);
  CHECK_EQ(rb.available_frames(), 3u);

  std::vector<int16_t> out(6, 0);
  CHECK_EQ(rb.read(out.data(), 3), 3u);
  CHECK_EQ(out, in);
  CHECK_EQ(rb.available_frames(), 0u);
}

TEST("ring/wraps around the end of the buffer") {
  RingBuffer rb(8, 1);
  std::vector<int16_t> in(6);
  for (int i = 0; i < 6; ++i) in[i] = static_cast<int16_t>(i);
  std::vector<int16_t> out(6);

  rb.write(in.data(), 6);
  rb.read(out.data(), 6);
  // Second pass straddles the wrap point.
  CHECK_EQ(rb.write(in.data(), 6), 6u);
  CHECK_EQ(rb.read(out.data(), 6), 6u);
  CHECK_EQ(out, in);
}

TEST("ring/write beyond capacity is short and counted") {
  RingBuffer rb(8, 1);
  std::vector<int16_t> in(20, 7);
  CHECK_EQ(rb.write(in.data(), 20), 8u);
  CHECK_EQ(rb.dropped_frames(), 12u);
  CHECK_EQ(rb.free_frames(), 0u);
}

TEST("ring/read_padded zero-fills and counts the underrun") {
  RingBuffer rb(16, 2);
  std::vector<int16_t> in{9, 9, 9, 9};
  rb.write(in.data(), 2);

  std::vector<int16_t> out(10, -1);
  CHECK_EQ(rb.read_padded(out.data(), 5), 2u);
  CHECK_EQ(rb.underruns(), 1u);
  CHECK_EQ(out[0], 9);
  CHECK_EQ(out[3], 9);
  // Remaining frames filled with silence, not stale data.
  for (size_t i = 4; i < out.size(); ++i) CHECK_EQ(out[i], 0);
}

TEST("ring/clear discards pending audio") {
  RingBuffer rb(16, 1);
  std::vector<int16_t> in(8, 1);
  rb.write(in.data(), 8);
  rb.clear();
  CHECK_EQ(rb.available_frames(), 0u);
  CHECK_EQ(rb.underruns(), 0u);
}

TEST("ring/survives a concurrent producer and consumer") {
  // The real failure mode is a torn read across the wrap, so push far more
  // frames than the buffer holds and check every value arrives in order.
  RingBuffer rb(256, 1);
  constexpr int kTotal = 200000;

  std::atomic<bool> producer_done{false};
  std::thread producer([&] {
    int next = 0;
    while (next < kTotal) {
      int16_t v = static_cast<int16_t>(next & 0x7fff);
      if (rb.write(&v, 1) == 1) ++next;
      else std::this_thread::yield();
    }
    producer_done = true;
  });

  int received = 0;
  bool ordered = true;
  while (received < kTotal) {
    int16_t v = 0;
    if (rb.read(&v, 1) == 1) {
      if (v != static_cast<int16_t>(received & 0x7fff)) ordered = false;
      ++received;
    } else if (producer_done && rb.available_frames() == 0) {
      break;
    }
  }

  producer.join();
  CHECK(ordered);
  CHECK_EQ(received, kTotal);
}
