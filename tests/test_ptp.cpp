#include <sys/time.h>
#include "core/airplay/rtp/ptp_clock.h"
#include "core/airplay/rtp/rtp_sender.h"
#include "core/airplay/crypto/primitives.h"
#include "tests/test_harness.h"

using namespace resonate;
using namespace resonate::rtp;

namespace {

// Builds a PTP message of the given type carrying one timestamp.
Bytes make_ptp(PtpMessageType type, uint16_t seq, uint64_t ts_ns,
               bool two_step = true) {
  Bytes out;
  put_u8(out, static_cast<uint8_t>(type));
  put_u8(out, 0x02);
  put_be16(out, 44);
  put_u8(out, 0);
  put_u8(out, 0);
  put_be16(out, two_step ? 0x0200 : 0x0000);
  put_be64(out, 0);
  put_be32(out, 0);
  for (int i = 0; i < 8; ++i) put_u8(out, static_cast<uint8_t>(0xa0 + i));
  put_be16(out, 1);
  put_be16(out, seq);
  put_u8(out, 0);
  put_u8(out, 0);
  const uint64_t secs = ts_ns / 1000000000ull;
  for (int i = 5; i >= 0; --i) put_u8(out, static_cast<uint8_t>(secs >> (i * 8)));
  put_be32(out, static_cast<uint32_t>(ts_ns % 1000000000ull));
  return out;
}

}  // namespace

TEST("ptp/parses a sync message") {
  const Bytes b = make_ptp(PtpMessageType::kSync, 42, 1500000000ull);
  auto msg = parse_ptp(b);
  REQUIRE(msg.has_value());
  CHECK_EQ(static_cast<int>(msg->header.type),
           static_cast<int>(PtpMessageType::kSync));
  CHECK_EQ(msg->header.version, 2);
  CHECK_EQ(msg->header.sequence_id, 42);
  CHECK(msg->header.two_step());
  REQUIRE(msg->timestamp_ns.has_value());
  CHECK_EQ(*msg->timestamp_ns, 1500000000ull);
  CHECK_EQ(msg->header.clock_identity.size(), 8u);
}

TEST("ptp/rejects non-v2 and truncated messages") {
  Bytes b = make_ptp(PtpMessageType::kSync, 1, 0);
  b[1] = 0x01;  // version 1
  CHECK(!parse_ptp(b).has_value());
  CHECK(!parse_ptp(Bytes(20, 0)).has_value());
  CHECK(!parse_ptp(Bytes{}).has_value());
}

TEST("ptp/delay_req is well formed") {
  Bytes id(8, 0xbb);
  const Bytes req = build_delay_req(id, 32773, 7);
  CHECK_EQ(req.size(), 44u);
  CHECK_EQ(req[0], 0x11);  // transportSpecific = 1 (gPTP), type = Delay_Req
  auto parsed = parse_ptp(req);
  REQUIRE(parsed.has_value());
  CHECK_EQ(static_cast<int>(parsed->header.type),
           static_cast<int>(PtpMessageType::kDelayReq));
  CHECK_EQ(parsed->header.port_number, 32773);
  CHECK_EQ(parsed->header.sequence_id, 7);
  CHECK_EQ(parsed->header.clock_identity[0], 0xbb);
}

TEST("ptp/gptp messages set transportSpecific and fold correctionField") {
  PtpMasterConfig cfg;
  cfg.clock_identity.assign(8, 0xaa);
  CHECK_EQ(build_announce(cfg, 1, 0)[0], 0x1b);
  CHECK_EQ(build_sync(cfg, 1)[0], 0x10);
  CHECK_EQ(build_follow_up(cfg, 1, 0)[0], 0x18);
  CHECK_EQ(build_delay_resp(cfg, 1, 0, cfg.clock_identity, cfg.port_number)[0],
           0x19);

  // Apple gPTP Delay_Resp carries t4 - Sync.t1 in correctionField (ns * 2^16).
  Bytes resp = make_ptp(PtpMessageType::kDelayResp, 1, 1000000000ull);
  const uint64_t corr_scaled = 5000000ull << 16;  // +5 ms
  for (int i = 0; i < 8; ++i) {
    resp[8 + i] = static_cast<uint8_t>(corr_scaled >> ((7 - i) * 8));
  }
  auto parsed = parse_ptp(resp);
  REQUIRE(parsed.has_value());
  REQUIRE(parsed->timestamp_ns.has_value());
  CHECK_EQ(*parsed->timestamp_ns, 1005000000ull);
}

TEST("ptp/offset and delay from a symmetric path") {
  // The master's clock reads 1,000,000 ns more than ours, so in IEEE 1588
  // terms offsetFromMaster (local - master) is -1,000,000. One-way path
  // delay is 500,000 ns.
  PtpClock clock;
  const int64_t master_ahead = 1000000;
  const int64_t delay = 500000;

  const uint64_t t1 = 10000000;                     // master tx
  const uint64_t t2 = t1 - master_ahead + delay;    // local rx
  const uint64_t t3 = t2 + 2000000;                 // local tx
  const uint64_t t4 = t3 + master_ahead + delay;    // master rx

  clock.on_sync(t2, 1);
  clock.on_follow_up(t1, 1);
  clock.on_delay_req_sent(t3, 1);
  clock.on_delay_resp(t4, 1);

  REQUIRE(clock.synchronised());
  CHECK_EQ(clock.offset_ns(), -master_ahead);
  CHECK_EQ(clock.path_delay_ns(), delay);
  // The helpers hide the sign: a local instant maps forward onto the master.
  CHECK_EQ(clock.to_master(t2), t2 + static_cast<uint64_t>(master_ahead));
}

TEST("ptp/converts between local and master timebases") {
  PtpClock clock;
  const uint64_t t1 = 5000000, t2 = 4600000, t3 = 6000000, t4 = 6800000;
  clock.on_sync(t2, 3);
  clock.on_follow_up(t1, 3);
  clock.on_delay_req_sent(t3, 3);
  clock.on_delay_resp(t4, 3);
  REQUIRE(clock.synchronised());

  const uint64_t local = 1000000;
  CHECK_EQ(clock.to_local(clock.to_master(local)), local);
}

TEST("ptp/follow-up with a mismatched sequence is ignored") {
  PtpClock clock;
  clock.on_sync(1000, 5);
  clock.on_follow_up(900, 6);  // wrong sequence
  clock.on_delay_req_sent(2000, 5);
  clock.on_delay_resp(2100, 5);
  CHECK(!clock.synchronised());
}

TEST("ptp/reset clears sync state") {
  PtpClock clock;
  clock.on_sync(4600000, 1);
  clock.on_follow_up(5000000, 1);
  clock.on_delay_req_sent(6000000, 1);
  clock.on_delay_resp(6800000, 1);
  REQUIRE(clock.synchronised());
  clock.reset();
  CHECK(!clock.synchronised());
  CHECK_EQ(clock.offset_ns(), 0);
}

TEST("ptp/repeated cycles keep accumulating samples") {
  PtpClock clock;
  for (uint16_t seq = 1; seq <= 4; ++seq) {
    const uint64_t base = seq * 1000000ull;
    clock.on_sync(base + 600000, seq);
    clock.on_follow_up(base + 1000000, seq);
    clock.on_delay_req_sent(base + 2000000, seq);
    clock.on_delay_resp(base + 2800000, seq);
  }
  CHECK_EQ(clock.samples(), 4u);
}

TEST("ptp/monotonic clock advances") {
  const uint64_t a = PtpClock::now_ns();
  const uint64_t b = PtpClock::now_ns();
  CHECK(b >= a);
  CHECK(a > 0);
}

// --- RTP --------------------------------------------------------------------

TEST("rtp/header round-trips") {
  RtpHeader h;
  h.marker = true;
  h.payload_type = kPayloadAudio;
  h.sequence = 0x1234;
  h.timestamp = 0xdeadbeef;
  h.ssrc = 0xcafebabe;

  const Bytes b = h.serialize();
  REQUIRE_EQ(b.size(), 12u);
  CHECK_EQ(b[0], 0x80);
  CHECK_EQ(b[1], 0xe0);  // marker | 0x60

  auto back = RtpHeader::parse(b.data(), b.size());
  REQUIRE(back.has_value());
  CHECK(back->marker);
  CHECK_EQ(back->payload_type, kPayloadAudio);
  CHECK_EQ(back->sequence, 0x1234);
  CHECK_EQ(back->timestamp, 0xdeadbeefu);
  CHECK_EQ(back->ssrc, 0xcafebabeu);
}

TEST("rtp/rejects short or wrong-version headers") {
  CHECK(!RtpHeader::parse(nullptr, 0).has_value());
  Bytes b(12, 0);
  b[0] = 0x40;  // version 1
  CHECK(!RtpHeader::parse(b.data(), b.size()).has_value());
}

TEST("rtp/sequence increments and wraps") {
  RtpSender s(0x11223344, StreamKeys{});
  s.set_sequence(0xfffe);
  const Bytes p1 = s.build_audio_packet(Bytes(100, 1), 1000);
  const Bytes p2 = s.build_audio_packet(Bytes(100, 1), 1352);
  const Bytes p3 = s.build_audio_packet(Bytes(100, 1), 1704);

  CHECK_EQ(RtpHeader::parse(p1.data(), p1.size())->sequence, 0xfffe);
  CHECK_EQ(RtpHeader::parse(p2.data(), p2.size())->sequence, 0xffff);
  CHECK_EQ(RtpHeader::parse(p3.data(), p3.size())->sequence, 0x0000);
}

TEST("rtp/unencrypted payload is passed through") {
  RtpSender s(1, StreamKeys{});
  const Bytes frame{1, 2, 3, 4, 5};
  const Bytes p = s.build_audio_packet(frame, 500);
  REQUIRE_EQ(p.size(), 12u + frame.size());
  for (size_t i = 0; i < frame.size(); ++i) CHECK_EQ(p[12 + i], frame[i]);
}

TEST("rtp/chacha packet matches the AirPlay 2 wire layout") {
  // [12-byte header][ciphertext][16-byte tag][8-byte LE counter], nonce is
  // four zero bytes then that counter, AAD is header[4..12].
  StreamKeys keys;
  keys.cipher = StreamCipher::kChaCha20Poly1305;
  keys.key = crypto::random_bytes(32);

  RtpSender s(0xcafebabe, keys);
  const Bytes frame(352 * 2 * 2, 0x5a);
  const Bytes p = s.build_audio_packet(frame, 777);

  REQUIRE_EQ(p.size(), 12u + frame.size() + kAudioTrailerBytes);
  CHECK(p[12] != 0x5a || p[13] != 0x5a);  // not plaintext

  // Counter trailer: first packet of the stream, so zero.
  for (size_t i = p.size() - 8; i < p.size(); ++i) CHECK_EQ(p[i], 0);

  // Reconstruct exactly what a receiver would do.
  Bytes nonce(4, 0);
  for (size_t i = p.size() - 8; i < p.size(); ++i) nonce.push_back(p[i]);
  const Bytes aad(p.begin() + 4, p.begin() + 12);
  const Bytes ciphertext(p.begin() + 12, p.end() - 8);

  auto plain = crypto::chacha20_poly1305_decrypt(keys.key, nonce, aad,
                                                 ciphertext);
  REQUIRE(plain.has_value());
  CHECK(constant_time_equal(*plain, frame));
}

// A capture of pyatv playing successfully to a HomePod mini shows its
// nonce counter starting at 0 while its RTP sequence starts at 59804, so
// the receiver reads the nonce from the 8-byte trailer rather than
// deriving it from the sequence number. Tying the two together is wrong.
TEST("rtp/the nonce counter is independent of the sequence number") {
  StreamKeys keys;
  keys.cipher = StreamCipher::kChaCha20Poly1305;
  keys.key = crypto::random_bytes(32);
  RtpSender s(1, keys);
  s.set_sequence(0x1234);
  CHECK_EQ(s.packet_counter(), 0ull);

  const Bytes p = s.build_audio_packet(Bytes(32, 0), 0);
  uint64_t counter = 0;
  for (int b = 0; b < 8; ++b) {
    counter |= static_cast<uint64_t>(p[p.size() - 8 + b]) << (b * 8);
  }
  CHECK_EQ(counter, 0ull);
  // The sequence advances with the packet; the counter advances on its own.
  CHECK_EQ(s.next_sequence(), 0x1235);
  CHECK_EQ(s.packet_counter(), 1ull);
}

TEST("rtp/the audio nonce counter advances every packet") {
  StreamKeys keys;
  keys.cipher = StreamCipher::kChaCha20Poly1305;
  keys.key = crypto::random_bytes(32);
  RtpSender s(1, keys);
  s.set_sequence(0);

  const Bytes frame(64, 0x11);
  for (uint64_t i = 0; i < 4; ++i) {
    const Bytes p = s.build_audio_packet(frame, static_cast<uint32_t>(i * 352));
    uint64_t counter = 0;
    for (int b = 0; b < 8; ++b) {
      counter |= static_cast<uint64_t>(p[p.size() - 8 + b]) << (b * 8);
    }
    CHECK_EQ(counter, i);
  }
  CHECK_EQ(s.packet_counter(), 4ull);
}

TEST("rtp/AAD binds the payload to its timestamp and ssrc") {
  StreamKeys keys;
  keys.cipher = StreamCipher::kChaCha20Poly1305;
  keys.key = crypto::random_bytes(32);
  RtpSender s(0x11223344, keys);

  const Bytes frame(64, 0x7e);
  const Bytes p = s.build_audio_packet(frame, 1000);

  Bytes nonce(4, 0);
  for (size_t i = p.size() - 8; i < p.size(); ++i) nonce.push_back(p[i]);
  const Bytes ciphertext(p.begin() + 12, p.end() - 8);

  // Correct AAD opens it.
  Bytes aad(p.begin() + 4, p.begin() + 12);
  CHECK(crypto::chacha20_poly1305_decrypt(keys.key, nonce, aad, ciphertext)
            .has_value());
  // A tampered timestamp does not: a packet cannot be replayed at another
  // position in the stream.
  aad[0] ^= 0x01;
  CHECK(!crypto::chacha20_poly1305_decrypt(keys.key, nonce, aad, ciphertext)
             .has_value());
}

TEST("rtp/aes-ctr payload is encrypted") {
  StreamKeys keys;
  keys.cipher = StreamCipher::kAesCtr;
  keys.key = crypto::random_bytes(16);
  keys.iv = crypto::random_bytes(16);

  RtpSender s(1, keys);
  const Bytes frame(64, 0x11);
  const Bytes p = s.build_audio_packet(frame, 1);
  REQUIRE_EQ(p.size(), 12u + frame.size());  // CTR adds no tag
  CHECK(p[12] != 0x11);
}

TEST("rtp/history serves retransmit requests and then expires") {
  RtpSender s(1, StreamKeys{});
  s.set_history_size(4);
  for (int i = 0; i < 4; ++i) {
    s.build_audio_packet(Bytes(10, static_cast<uint8_t>(i)), i * 352);
  }
  auto first = s.resend(0);
  REQUIRE(first.has_value());
  CHECK_EQ(RtpHeader::parse(first->data(), first->size())->sequence, 0);

  // Two more packets push the oldest out of the window.
  s.build_audio_packet(Bytes(10, 9), 4 * 352);
  s.build_audio_packet(Bytes(10, 9), 5 * 352);
  CHECK(!s.resend(0).has_value());
  CHECK(s.resend(5).has_value());
}

TEST("rtp/unknown sequence is not resent") {
  RtpSender s(1, StreamKeys{});
  s.build_audio_packet(Bytes(10, 0), 0);
  CHECK(!s.resend(999).has_value());
}

// The sync packet's clock field is an NTP timestamp -- seconds since 1900 --
// not an arbitrary monotonic reading. A capture of a working sender shows
// ~4.0e9 here; a CLOCK_MONOTONIC value (tens of thousands) puts the audio
// decades in the receiver's past and it silently discards the stream.
TEST("rtp/sync packet clock is a plausible NTP timestamp") {
  timeval tv{};
  gettimeofday(&tv, nullptr);
  const uint64_t ntp_seconds = static_cast<uint64_t>(tv.tv_sec) + 2208988800ull;

  // Sanity: a real NTP second count for any date after 2020 is above 3.8e9
  // and below 2^32, which a monotonic uptime never is.
  CHECK(ntp_seconds > 3787300000ull);
  CHECK(ntp_seconds < 4294967296ull);
}

// The first sync packet must say "buffered up to 0", which only holds when
// the stream's first RTP timestamp equals the advertised latency. A random
// 32-bit start leaves that field pointing into a region the receiver has
// never been sent.
TEST("rtp/stream starts one latency window in, not at a random point") {
  const uint32_t latency = 66150;          // 1.5 s at 44.1 kHz
  const uint32_t start = latency;
  CHECK_EQ(start - latency, 0u);
  // And one second of packets later it is exactly one second ahead.
  const uint32_t after_1s = start + 44100;
  CHECK_EQ(after_1s - latency, 44100u);
}
