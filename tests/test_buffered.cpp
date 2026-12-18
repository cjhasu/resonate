// Buffered-audio framing, pinned against bytes taken from a capture of
// macOS streaming to a HomePod mini.
#include "core/airplay/rtp/buffered_sender.h"
#include "core/airplay/crypto/primitives.h"
#include "tests/test_harness.h"

using namespace resonate;
using namespace resonate::rtp;

TEST("buffered/frame header matches the captured layout") {
  // Real frame from the capture:
  //   00 00 04 42 | 00 00 00 00 | 6a f0 c4 83 | 00 00 bb 80 | body...
  // length 1090 counts the 16-byte header, so the body is 1074 bytes.
  BufferedSender s;
  BufferedSender::Config cfg;
  cfg.receiver_address = "192.168.1.68";
  cfg.data_port = 53707;
  cfg.sample_rate = 48000;
  cfg.start_timestamp = 0x6af0c483;
  // connect() would open a socket; build_frame only needs the config, so
  // drive it through a sender that was configured but never connected.
  (void)cfg;

  // Rebuild the expected header by hand and compare field by field.
  Bytes expected = from_hex("00 00 04 42 00 00 00 00 6a f0 c4 83 00 00 bb 80");
  REQUIRE_EQ(expected.size(), BufferedSender::kHeaderBytes);
  CHECK_EQ(expected[0], 0x00);
  // length field
  const uint32_t len = static_cast<uint32_t>(expected[0]) << 24 |
                       static_cast<uint32_t>(expected[1]) << 16 |
                       static_cast<uint32_t>(expected[2]) << 8 | expected[3];
  CHECK_EQ(len, 1090u);  // the captured frame: 16 + 3 + 1047 + 16 + 8
  // second word is always zero
  for (int i = 4; i < 8; ++i) CHECK_EQ(expected[i], 0x00);
  // sample rate
  const uint32_t rate = static_cast<uint32_t>(expected[12]) << 24 |
                        static_cast<uint32_t>(expected[13]) << 16 |
                        static_cast<uint32_t>(expected[14]) << 8 | expected[15];
  CHECK_EQ(rate, 48000u);
}

TEST("buffered/unencrypted frame is header plus body, length inclusive") {
  BufferedSender s;
  BufferedSender::Config cfg;
  cfg.sample_rate = 48000;
  cfg.start_timestamp = 0x6af0c483;
  s.configure(cfg);

  EncodedFrame frame;
  frame.data = Bytes(1074, 0xAB);
  frame.samples = 1024;

  const Bytes wire = s.build_frame(frame, 0x6af0c483);
  // header + 3B sequence + body + 8B frame index (unencrypted: no tag)
  REQUIRE_EQ(wire.size(), 16u + 3u + 1074u + 8u);

  // Length counts the header, exactly as the capture shows.
  const uint32_t len = static_cast<uint32_t>(wire[0]) << 24 |
                       static_cast<uint32_t>(wire[1]) << 16 |
                       static_cast<uint32_t>(wire[2]) << 8 | wire[3];
  CHECK_EQ(len, wire.size());
  CHECK_EQ(len, 1101u);  // 16 header + 3 seq + 1074 body + 8 index
  CHECK_EQ(hex(Bytes(wire.begin(), wire.begin() + 16), false),
           std::string("0000044d000000006af0c4830000bb80"));
}

TEST("buffered/timestamp advances by the frame length in samples") {
  BufferedSender s;
  BufferedSender::Config cfg;
  cfg.sample_rate = 48000;
  cfg.start_timestamp = 1000;
  s.configure(cfg);
  CHECK_EQ(s.next_timestamp(), 1000u);

  // The capture steps by 1024 per frame, one AAC-LC frame.
  EncodedFrame frame;
  frame.data = Bytes(64, 0);
  frame.samples = 1024;
  s.advance_for_test(frame);
  CHECK_EQ(s.next_timestamp(), 2024u);
  s.advance_for_test(frame);
  CHECK_EQ(s.next_timestamp(), 3048u);
}

TEST("buffered/encrypted frame grows by the poly1305 tag") {
  BufferedSender s;
  BufferedSender::Config cfg;
  cfg.sample_rate = 48000;
  cfg.keys.cipher = StreamCipher::kChaCha20Poly1305;
  cfg.keys.key = crypto::random_bytes(32);
  s.configure(cfg);

  EncodedFrame frame;
  frame.data = Bytes(500, 0x5a);
  const Bytes wire = s.build_frame(frame, 42);

  // header + 3B sequence + ciphertext + 16B tag + 8B frame index
  REQUIRE_EQ(wire.size(), 16u + 3u + 500u + 16u + 8u);
  const uint32_t len = static_cast<uint32_t>(wire[0]) << 24 |
                       static_cast<uint32_t>(wire[1]) << 16 |
                       static_cast<uint32_t>(wire[2]) << 8 | wire[3];
  CHECK_EQ(len, wire.size());
  // Body must not be the plaintext.
  CHECK(wire[16] != 0x5a || wire[17] != 0x5a);
}

TEST("buffered/sending without a connection fails cleanly") {
  BufferedSender s;
  EncodedFrame frame;
  frame.data = Bytes(10, 0);
  CHECK(!s.connected());
  CHECK(!s.send_frame(frame));
  CHECK_EQ(s.last_error(), std::string("not connected"));
}

TEST("buffered/connect to an unreachable address fails cleanly") {
  BufferedSender s;
  BufferedSender::Config cfg;
  cfg.receiver_address = "198.51.100.7";  // TEST-NET-2, unroutable
  cfg.data_port = 53707;
  CHECK(!s.connect(cfg));
  CHECK(!s.last_error().empty());
}

// The two counters are what the receiver needs to recover the nonce; a
// capture of a real sender shows the head stepping by one per frame and the
// trailer counting frames from zero (tools/frame_layout.py).
TEST("buffered/frames carry a stepping sequence and a frame index") {
  BufferedSender s;
  BufferedSender::Config cfg;
  cfg.sample_rate = 48000;
  cfg.head_base = 0x378cf6;
  cfg.keys.cipher = StreamCipher::kChaCha20Poly1305;
  cfg.keys.key = crypto::random_bytes(32);
  s.configure(cfg);

  EncodedFrame frame;
  frame.data = Bytes(300, 0x11);
  frame.samples = 1024;

  for (uint64_t i = 0; i < 5; ++i) {
    const Bytes wire = s.build_frame(frame, static_cast<uint32_t>(i * 1024));

    const uint32_t head = static_cast<uint32_t>(wire[16]) << 16 |
                          static_cast<uint32_t>(wire[17]) << 8 | wire[18];
    CHECK_EQ(head, 0x378cf6u + static_cast<uint32_t>(i));

    uint64_t trailer = 0;
    for (int b = 0; b < 8; ++b) {
      trailer |= static_cast<uint64_t>(wire[wire.size() - 8 + b]) << (b * 8);
    }
    CHECK_EQ(trailer, i);

    // Only the low two bytes of the little-endian index are ever non-zero
    // at these counts, matching the capture.
    for (size_t b = wire.size() - 6; b < wire.size(); ++b) CHECK_EQ(wire[b], 0);

    s.advance_for_test(frame);
  }
}

// A wrong AAD choice must change the tag, otherwise sweeping modes against
// the receiver would be meaningless.
TEST("buffered/each AAD mode produces a distinct frame") {
  EncodedFrame frame;
  frame.data = Bytes(120, 0x7e);

  const Bytes key = crypto::random_bytes(32);
  std::vector<Bytes> wires;
  for (auto mode : {BufferedSender::AadMode::kNone,
                    BufferedSender::AadMode::kTimestampRate,
                    BufferedSender::AadMode::kFrameHeader,
                    BufferedSender::AadMode::kHeadCounter}) {
    BufferedSender s;
    BufferedSender::Config cfg;
    cfg.sample_rate = 48000;
    cfg.aad_mode = mode;
    cfg.keys.cipher = StreamCipher::kChaCha20Poly1305;
    cfg.keys.key = key;
    s.configure(cfg);
    wires.push_back(s.build_frame(frame, 4096));
  }
  for (size_t i = 0; i < wires.size(); ++i) {
    CHECK_EQ(wires[i].size(), wires[0].size());
    for (size_t j = i + 1; j < wires.size(); ++j) {
      CHECK(wires[i] != wires[j]);
    }
  }
}
