#include "core/aap/aap_codec.h"
#include "core/aap/aap_session.h"
#include "tests/test_harness.h"

using namespace resonate;
using namespace resonate::aap;

TEST("aap/noise control frame layout") {
  Bytes f = encode_noise_control(NoiseControl::kTransparency);
  // 04 00 04 00 | 09 00 | 0d | 03 00 00 00
  CHECK_EQ(hex(f, false), std::string("040004000900") + "0d" + "03000000");
  CHECK_EQ(f.size(), 11u);
}

TEST("aap/every noise mode encodes a distinct value") {
  CHECK_EQ(encode_noise_control(NoiseControl::kOff)[7], 0x01);
  CHECK_EQ(encode_noise_control(NoiseControl::kNoiseCancellation)[7], 0x02);
  CHECK_EQ(encode_noise_control(NoiseControl::kTransparency)[7], 0x03);
  CHECK_EQ(encode_noise_control(NoiseControl::kAdaptive)[7], 0x04);
}

TEST("aap/conversational awareness uses 1/2 not 1/0") {
  CHECK_EQ(encode_conversational_awareness(true)[7], 0x01);
  CHECK_EQ(encode_conversational_awareness(false)[7], 0x02);
}

TEST("aap/handshake and filter frames carry the prefix") {
  for (const Bytes& f : {encode_handshake(), encode_notification_filter(),
                         encode_feature_flags()}) {
    REQUIRE(f.size() >= 6);
    CHECK(is_aap_frame(f.data(), f.size()));
    CHECK_EQ(f[0], 0x04);
    CHECK_EQ(f[2], 0x04);
  }
}

TEST("aap/decode battery notification") {
  // two buds + case
  Bytes f = from_hex(
      "04 00 04 00 04 00 03"
      "02 01 55 01 01"    // right 85% charging
      "04 01 4b 02 01"    // left  75% discharging
      "08 01 64 02 01");  // case 100% discharging
  auto ev = decode(f);
  REQUIRE(ev.has_value());
  REQUIRE_EQ(static_cast<int>(ev->kind), static_cast<int>(EventKind::kBattery));
  REQUIRE_EQ(ev->battery.size(), 3u);

  CHECK_EQ(static_cast<int>(ev->battery[0].component),
           static_cast<int>(Component::kRight));
  CHECK_EQ(ev->battery[0].level_percent, 85);
  CHECK_EQ(static_cast<int>(ev->battery[0].state),
           static_cast<int>(ChargeState::kCharging));
  CHECK(ev->battery[0].known);

  CHECK_EQ(static_cast<int>(ev->battery[1].component),
           static_cast<int>(Component::kLeft));
  CHECK_EQ(ev->battery[1].level_percent, 75);
  CHECK_EQ(ev->battery[2].level_percent, 100);
}

TEST("aap/battery level above 100 is reported as unknown") {
  Bytes f = from_hex("04 00 04 00 04 00 01  02 01 ff 02 01");
  auto ev = decode(f);
  REQUIRE(ev.has_value());
  REQUIRE_EQ(ev->battery.size(), 1u);
  CHECK(!ev->battery[0].known);
  CHECK_EQ(ev->battery[0].level_percent, 0);
}

TEST("aap/decode ear detection") {
  Bytes f = from_hex("04 00 04 00 06 00 00 01");
  auto ev = decode(f);
  REQUIRE(ev.has_value());
  CHECK_EQ(static_cast<int>(ev->kind),
           static_cast<int>(EventKind::kEarDetection));
  CHECK_EQ(static_cast<int>(ev->primary), static_cast<int>(EarStatus::kInEar));
  CHECK_EQ(static_cast<int>(ev->secondary),
           static_cast<int>(EarStatus::kOutOfEar));
}

TEST("aap/decode noise control echo") {
  Bytes f = from_hex("04 00 04 00 09 00 0d 02 00 00 00");
  auto ev = decode(f);
  REQUIRE(ev.has_value());
  CHECK_EQ(static_cast<int>(ev->kind),
           static_cast<int>(EventKind::kNoiseControlChanged));
  CHECK_EQ(static_cast<int>(ev->noise_control),
           static_cast<int>(NoiseControl::kNoiseCancellation));
}

TEST("aap/unknown setting id falls through to kSettingChanged") {
  Bytes f = from_hex("04 00 04 00 09 00 7e 01 00 00 00");
  auto ev = decode(f);
  REQUIRE(ev.has_value());
  CHECK_EQ(static_cast<int>(ev->kind),
           static_cast<int>(EventKind::kSettingChanged));
  CHECK_EQ(ev->setting_id, 0x7e);
}

TEST("aap/rejects frames without the prefix or truncated") {
  CHECK(!decode(from_hex("05 00 04 00 09 00 0d 02 00 00 00")).has_value());
  CHECK(!decode(from_hex("04 00 04 00")).has_value());
  CHECK(!decode(from_hex("04 00 04 00 06 00 00")).has_value());  // ear, 1 byte
  CHECK(!decode(Bytes{}).has_value());
}

TEST("aap/truncated battery entry is rejected not half-parsed") {
  // count says 3, only 2 entries present
  Bytes f = from_hex("04 00 04 00 04 00 03  02 01 55 01 01  04 01 4b 02 01");
  auto ev = decode(f);
  REQUIRE(ev.has_value());
  // Decoder stops at the last complete entry rather than reading past the end.
  CHECK_EQ(ev->battery.size(), 2u);
}

TEST("aap/session queues opening frames in order") {
  Session s;
  s.start();
  auto f1 = s.next_outbound();
  auto f2 = s.next_outbound();
  auto f3 = s.next_outbound();
  REQUIRE(f1 && f2 && f3);
  CHECK_EQ(hex(*f1, false), hex(encode_handshake(), false));
  CHECK_EQ(hex(*f2, false), hex(encode_feature_flags(), false));
  CHECK_EQ(hex(*f3, false), hex(encode_notification_filter(), false));
  CHECK(!s.next_outbound().has_value());
  CHECK_EQ(static_cast<int>(s.state()),
           static_cast<int>(SessionState::kHandshakeSent));
}

TEST("aap/session reaches ready on notification") {
  Session s;
  s.start();
  while (s.next_outbound()) {}
  s.on_inbound(from_hex("04 00 04 00 09 00 0d 03 00 00 00"));
  CHECK_EQ(static_cast<int>(s.state()), static_cast<int>(SessionState::kReady));
  auto st = s.device_state();
  REQUIRE(st.noise_control.has_value());
  CHECK_EQ(static_cast<int>(*st.noise_control),
           static_cast<int>(NoiseControl::kTransparency));
}

TEST("aap/session tracks per-bud battery") {
  Session s;
  s.start();
  while (s.next_outbound()) {}
  s.on_inbound(from_hex("04 00 04 00 04 00 02  02 01 55 01 01  04 01 4b 02 01"));
  auto st = s.device_state();
  REQUIRE(st.right.has_value());
  REQUIRE(st.left.has_value());
  CHECK_EQ(st.right->level_percent, 85);
  CHECK_EQ(st.left->level_percent, 75);
  CHECK(!st.charging_case.has_value());
}

TEST("aap/session ear detection drives both_in_ear") {
  Session s;
  s.start();
  while (s.next_outbound()) {}
  s.on_inbound(from_hex("04 00 04 00 06 00 00 00"));
  CHECK(s.device_state().both_in_ear());
  s.on_inbound(from_hex("04 00 04 00 06 00 00 01"));
  CHECK(!s.device_state().both_in_ear());
  CHECK(s.device_state().any_in_ear());
  s.on_inbound(from_hex("04 00 04 00 06 00 01 01"));
  CHECK(!s.device_state().any_in_ear());
}

TEST("aap/cycle walks the four listening modes and wraps") {
  Session s;
  s.start();
  while (s.next_outbound()) {}
  CHECK_EQ(static_cast<int>(s.cycle_noise_control()),
           static_cast<int>(NoiseControl::kNoiseCancellation));
  CHECK_EQ(static_cast<int>(s.cycle_noise_control()),
           static_cast<int>(NoiseControl::kTransparency));
  CHECK_EQ(static_cast<int>(s.cycle_noise_control()),
           static_cast<int>(NoiseControl::kAdaptive));
  CHECK_EQ(static_cast<int>(s.cycle_noise_control()),
           static_cast<int>(NoiseControl::kOff));
  // four cycles queued four frames
  int n = 0;
  while (s.next_outbound()) ++n;
  CHECK_EQ(n, 4);
}

TEST("aap/event callback fires outside the lock") {
  Session s;
  s.start();
  while (s.next_outbound()) {}
  int calls = 0;
  s.set_event_callback([&](const Event& ev) {
    ++calls;
    // Re-entering the session from the callback must not deadlock.
    if (ev.kind == EventKind::kEarDetection) s.set_noise_control(NoiseControl::kOff);
  });
  s.on_inbound(from_hex("04 00 04 00 06 00 00 00"));
  CHECK_EQ(calls, 1);
  CHECK(s.has_outbound());
}

TEST("aap/malformed inbound does not fire callbacks") {
  Session s;
  int calls = 0;
  s.set_event_callback([&](const Event&) { ++calls; });
  s.on_inbound(from_hex("ff ff"));
  CHECK_EQ(calls, 0);
}

TEST("aap/noise control string mapping round-trips") {
  for (auto m : {NoiseControl::kOff, NoiseControl::kNoiseCancellation,
                 NoiseControl::kTransparency, NoiseControl::kAdaptive}) {
    auto back = noise_control_from_string(to_string(m));
    REQUIRE(back.has_value());
    CHECK_EQ(static_cast<int>(*back), static_cast<int>(m));
  }
  CHECK(!noise_control_from_string("nope").has_value());
}
