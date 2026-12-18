#include <cmath>
#include <vector>

#include "core/audio/alac_encoder.h"
#include "tests/test_harness.h"

using namespace resonate;
using namespace resonate::audio;

TEST("bitwriter/packs msb first") {
  BitWriter bw;
  bw.write(0b101, 3);
  bw.write(0b11110000, 8);
  bw.align_to_byte();
  // 101 11110000 -> 1011 1110 000(00000)
  CHECK_EQ(hex(bw.bytes(), false), std::string("be00"));
}

TEST("bitwriter/counts bits and pads to a byte") {
  BitWriter bw;
  bw.write(1, 1);
  CHECK_EQ(bw.bit_count(), 1u);
  bw.align_to_byte();
  CHECK_EQ(bw.bytes().size(), 1u);
  CHECK_EQ(bw.bytes()[0], 0x80);
}

TEST("bitwriter/align on a byte boundary adds nothing") {
  BitWriter bw;
  bw.write(0xab, 8);
  bw.align_to_byte();
  CHECK_EQ(bw.bytes().size(), 1u);
  bw.align_to_byte();
  CHECK_EQ(bw.bytes().size(), 1u);
}

TEST("bitwriter/16-bit values survive sign reinterpretation") {
  BitWriter bw;
  bw.write_signed(-32768, 16);
  bw.write_signed(32767, 16);
  bw.write_signed(-1, 16);
  CHECK_EQ(hex(bw.bytes(), false), std::string("80007fffffff"));
}

TEST("alac/magic cookie is 24 bytes with the expected fields") {
  AlacEncoder enc;
  const Bytes c = enc.magic_cookie();
  REQUIRE_EQ(c.size(), 24u);
  // frameLength 352 = 0x160
  CHECK_EQ(c[0], 0x00);
  CHECK_EQ(c[2], 0x01);
  CHECK_EQ(c[3], 0x60);
  CHECK_EQ(c[4], 0);    // compatibleVersion
  CHECK_EQ(c[5], 16);   // bitDepth
  CHECK_EQ(c[9], 2);    // numChannels
  // sampleRate 44100 = 0xAC44 in the last four bytes
  CHECK_EQ(c[22], 0xac);
  CHECK_EQ(c[23], 0x44);
}

TEST("alac/full frame header has the escape flag and no size field") {
  AlacEncoder enc;
  std::vector<int16_t> pcm(352 * 2, 0);
  const Bytes f = enc.encode_frame(pcm);

  // tag(3)=001 instance(4)=0000 unused(12)=0 header(4)=0001, then samples.
  // Byte 2 therefore holds the last 3 unused bits, the header nibble and the
  // first sample bit: 0b0000_0010.
  CHECK_EQ(f[0], 0x20);
  CHECK_EQ(f[1], 0x00);
  CHECK_EQ(f[2], 0x02);
  // 352 frames x 2 ch x 16 bit = 1408 bytes of payload + header + end tag
  CHECK_EQ(f.size(), 1412u);
}

TEST("alac/partial frame carries an explicit sample count") {
  AlacEncoder enc;
  std::vector<int16_t> pcm(100 * 2, 0);
  const Bytes full = enc.encode_frame(std::vector<int16_t>(352 * 2, 0));
  const Bytes part = enc.encode_frame(pcm);
  // The partial frame adds 32 bits of length but drops 252 frames of payload.
  CHECK(part.size() < full.size());
  CHECK_EQ(part.size(), 100u * 2 * 2 + 4 + 3 + 1);
}

TEST("alac/mono uses the single-channel element tag") {
  AlacConfig cfg;
  cfg.channels = 1;
  AlacEncoder enc(cfg);
  const Bytes f = enc.encode_frame(std::vector<int16_t>(352, 0));
  CHECK_EQ(f[0], 0x00);  // ID_SCE = 0 in the top 3 bits
}

TEST("alac/encoded frame never exceeds max_packet_bytes") {
  AlacEncoder enc;
  std::vector<int16_t> pcm(352 * 2);
  for (size_t i = 0; i < pcm.size(); ++i) {
    pcm[i] = static_cast<int16_t>((i % 2) ? 32767 : -32768);
  }
  const Bytes f = enc.encode_frame(pcm);
  CHECK(f.size() <= enc.max_packet_bytes());
}

TEST("alac/payload reproduces the input samples bit for bit") {
  // The escape frame stores samples verbatim, so they must be findable in
  // the output at the expected offset. ffmpeg validates the whole bitstream
  // (tools/validate_alac.sh); this catches a regression without ffmpeg.
  AlacEncoder enc;
  std::vector<int16_t> pcm(352 * 2, 0);
  pcm[0] = static_cast<int16_t>(0x1234);
  pcm[1] = static_cast<int16_t>(0x5678);

  const Bytes f = enc.encode_frame(pcm);
  // Header is 3 + 4 + 12 + 4 = 23 bits, so samples start mid-byte.
  // Rather than re-deriving the shift, check the bytes the shift produces.
  BitWriter expect;
  expect.write(1, 3);
  expect.write(0, 4);
  expect.write(0, 12);
  expect.write(1, 4);
  expect.write_signed(0x1234, 16);
  expect.write_signed(0x5678, 16);
  const Bytes prefix = expect.bytes();
  for (size_t i = 0; i < prefix.size(); ++i) CHECK_EQ(f[i], prefix[i]);
}
