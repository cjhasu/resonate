// Encodes a known PCM signal to ALAC, wraps it in a CAF file, and writes both
// the CAF and the original PCM. tools/validate_alac.sh then decodes the CAF
// with ffmpeg and checks the result is bit-identical to the input.
//
// Round-tripping through our own code could not catch a wrong bitstream; an
// independent decoder can.
#include <cmath>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "core/audio/alac_encoder.h"
#include "core/util/bytes.h"

using namespace resonate;
using namespace resonate::audio;

namespace {

void put_chunk_header(Bytes& out, const char* type, int64_t size) {
  out.insert(out.end(), type, type + 4);
  put_be64(out, static_cast<uint64_t>(size));
}

double be_double_bits(double d) { return d; }

void put_be_double(Bytes& out, double d) {
  uint64_t bits;
  std::memcpy(&bits, &d, sizeof(bits));
  put_be64(out, bits);
}

Bytes build_caf(const AlacEncoder& enc, const std::vector<Bytes>& packets,
                const std::vector<uint32_t>& packet_frames) {
  Bytes out;
  // File header
  out.insert(out.end(), {'c', 'a', 'f', 'f'});
  put_be16(out, 1);  // version
  put_be16(out, 0);  // flags

  // Audio description
  Bytes desc;
  put_be_double(desc, static_cast<double>(enc.config().sample_rate));
  desc.insert(desc.end(), {'a', 'l', 'a', 'c'});
  put_be32(desc, 0);                              // format flags
  put_be32(desc, 0);                              // bytes per packet (variable)
  put_be32(desc, enc.config().frames_per_packet);
  put_be32(desc, enc.config().channels);
  put_be32(desc, 0);                              // bits per channel (0 = VBR)
  put_chunk_header(out, "desc", static_cast<int64_t>(desc.size()));
  put_bytes(out, desc);

  // Magic cookie
  const Bytes cookie = enc.magic_cookie();
  put_chunk_header(out, "kuki", static_cast<int64_t>(cookie.size()));
  put_bytes(out, cookie);

  // Packet table: variable packet sizes as BER-style varints.
  Bytes pakt;
  int64_t total_frames = 0;
  for (uint32_t f : packet_frames) total_frames += f;
  put_be64(pakt, static_cast<uint64_t>(packets.size()));  // mNumberPackets
  put_be64(pakt, static_cast<uint64_t>(total_frames));    // mNumberValidFrames
  put_be32(pakt, 0);                                      // priming frames
  put_be32(pakt, 0);                                      // remainder frames
  for (const auto& p : packets) {
    uint32_t v = static_cast<uint32_t>(p.size());
    uint8_t tmp[5];
    int n = 0;
    do {
      tmp[n++] = static_cast<uint8_t>(v & 0x7f);
      v >>= 7;
    } while (v);
    for (int i = n - 1; i >= 0; --i) {
      pakt.push_back(static_cast<uint8_t>(tmp[i] | (i ? 0x80 : 0x00)));
    }
  }
  put_chunk_header(out, "pakt", static_cast<int64_t>(pakt.size()));
  put_bytes(out, pakt);

  // Audio data
  Bytes data;
  put_be32(data, 0);  // edit count
  for (const auto& p : packets) put_bytes(data, p);
  put_chunk_header(out, "data", static_cast<int64_t>(data.size()));
  put_bytes(out, data);

  return out;
}

bool write_file(const std::string& path, const Bytes& b) {
  FILE* f = fopen(path.c_str(), "wb");
  if (!f) return false;
  fwrite(b.data(), 1, b.size(), f);
  fclose(f);
  return true;
}

}  // namespace

int main(int argc, char** argv) {
  const std::string out_dir = argc > 1 ? argv[1] : "/tmp";

  AlacConfig cfg;
  AlacEncoder enc(cfg);

  // A signal with full-scale excursions and sign changes: anything that gets
  // the bit packing or sign extension wrong will not survive it.
  const int kPackets = 40;
  std::vector<int16_t> pcm;
  for (int p = 0; p < kPackets; ++p) {
    for (uint32_t i = 0; i < cfg.frames_per_packet; ++i) {
      const double t = (p * cfg.frames_per_packet + i) / 44100.0;
      pcm.push_back(static_cast<int16_t>(32767 * std::sin(2 * M_PI * 440 * t)));
      pcm.push_back(static_cast<int16_t>(-32768 * std::cos(2 * M_PI * 997 * t)));
    }
  }
  // Pin the extremes explicitly.
  pcm[0] = -32768;
  pcm[1] = 32767;
  pcm[2] = 0;
  pcm[3] = -1;

  std::vector<Bytes> packets;
  std::vector<uint32_t> frames;
  for (int p = 0; p < kPackets; ++p) {
    const int16_t* src = pcm.data() + static_cast<size_t>(p) *
                                          cfg.frames_per_packet * cfg.channels;
    packets.push_back(enc.encode_frame(src, cfg.frames_per_packet));
    frames.push_back(cfg.frames_per_packet);
  }

  Bytes raw_pcm;
  for (int16_t s : pcm) put_le16(raw_pcm, static_cast<uint16_t>(s));

  if (!write_file(out_dir + "/alac_test.caf", build_caf(enc, packets, frames)) ||
      !write_file(out_dir + "/alac_test.pcm", raw_pcm)) {
    fprintf(stderr, "could not write output files\n");
    return 1;
  }

  size_t encoded = 0;
  for (const auto& p : packets) encoded += p.size();
  printf("packets      : %d\n", kPackets);
  printf("pcm bytes    : %zu\n", raw_pcm.size());
  printf("alac bytes   : %zu\n", encoded);
  printf("packet size  : %zu bytes (max allowed %zu)\n", packets[0].size(),
         enc.max_packet_bytes());
  printf("cookie       : %s\n", hex(enc.magic_cookie(), false).c_str());
  return 0;
}
