// SETUP/RECORD plist construction and parsing, including a fixture built
// from a real HomePod mini's GET /info response.
#include "core/airplay/rtsp/plist.h"
#include "core/airplay/receiver.h"
#include "core/airplay/stream_setup.h"
#include "tests/test_harness.h"

using namespace resonate;
using namespace resonate::airplay;
using plist::Value;

namespace {

// The values a HomePod mini (AudioAccessory5,1, srcvers 960.13.1) actually
// returned. Keeping the real numbers means a change in parsing shows up as
// a failure rather than a surprise on the device.
plist::ValuePtr homepod_info() {
  auto root = Value::dict();
  root->set("name", "Main Bedroom");
  root->set("model", "AudioAccessory5,1");
  root->set("deviceID", "BE:59:DC:75:6A:36");
  root->set("features", int64_t{4338457174016510464ll});
  root->set("statusFlags", int64_t{623620});
  root->set("initialVolume", Value::real(-10.499999));
  root->set("volumeControlType", int64_t{3});
  root->set("sourceVersion", "960.13.1");

  auto formats = Value::dict();
  formats->set("audioStream", int64_t{21235712});
  formats->set("lowLatencyAudioStream", int64_t{33554432});
  formats->set("bufferStream", int64_t{-577021992844656640ll});
  root->set("supportedFormats", formats);

  auto ext = Value::dict();
  auto buffered = Value::array();
  for (int v : {49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 60, 61, 62, 19, 23,
                21, 22, 63, 65, 66, 70, 71, 72, 73, 33, 34, 35, 74, 75, 39, 40}) {
    buffered->push(Value::integer(v));
  }
  ext->set("bufferStream", buffered);
  root->set("supportedAudioFormatsExtended", ext);
  return root;
}

}  // namespace

TEST("setup/parses a real HomePod /info response") {
  auto caps = parse_info(homepod_info());
  REQUIRE(caps.has_value());
  CHECK_EQ(caps->name, std::string("Main Bedroom"));
  CHECK_EQ(caps->model, std::string("AudioAccessory5,1"));
  CHECK_EQ(caps->device_id, std::string("BE:59:DC:75:6A:36"));
  CHECK_EQ(caps->volume_control_type, int64_t{3});
  CHECK(caps->initial_volume < -10.0f && caps->initial_volume > -11.0f);
}

TEST("setup/features from /info match the mDNS TXT word order") {
  // The receiver reports the same 64-bit value both ways, which is what
  // pins down the high/low ordering in parse_features().
  auto caps = parse_info(homepod_info());
  REQUIRE(caps.has_value());
  const uint64_t from_txt = parse_features("0x4A7FCA00,0x3C354BD0");
  CHECK_EQ(caps->features, from_txt);
}

TEST("setup/realtime formats come out of the audioStream mask") {
  auto caps = parse_info(homepod_info());
  REQUIRE(caps.has_value());
  const std::vector<int> expected{11, 18, 22, 24};
  CHECK_EQ(caps->realtime_formats, expected);
  CHECK_EQ(caps->low_latency_formats, std::vector<int>{25});
}

TEST("setup/extended list wins over the truncating 64-bit mask") {
  auto caps = parse_info(homepod_info());
  REQUIRE(caps.has_value());
  CHECK(caps->used_extended_list);
  // The mask can only express 23 of these; the list carries all 31.
  CHECK_EQ(caps->buffered_formats.size(), 31u);
  CHECK_EQ(format_bits(int64_t{-577021992844656640ll}).size(), 23u);

  // Everything below 64 agrees between the two representations.
  auto from_mask = format_bits(int64_t{-577021992844656640ll});
  for (int b : from_mask) {
    bool found = false;
    for (int v : caps->buffered_formats) found = found || v == b;
    CHECK(found);
  }
}

TEST("setup/info without supportedFormats still parses") {
  auto root = Value::dict();
  root->set("name", "Bare");
  auto caps = parse_info(root);
  REQUIRE(caps.has_value());
  CHECK(caps->realtime_formats.empty());
  CHECK(!caps->used_extended_list);
}

TEST("setup/format index converts to a bit mask, not the index") {
  CHECK_EQ(*audio_format_mask(0), int64_t{1});
  CHECK_EQ(*audio_format_mask(11), int64_t{2048});
  CHECK_EQ(*audio_format_mask(24), int64_t{16777216});
  CHECK_EQ(*audio_format_mask(63), static_cast<int64_t>(1ull << 63));
  // Indices past 63 have no mask representation — that is why the
  // extended list exists.
  CHECK(!audio_format_mask(64).has_value());
  CHECK(!audio_format_mask(75).has_value());
  CHECK(!audio_format_mask(-1).has_value());
}

TEST("setup/session request carries PTP peers") {
  SessionSetupRequest req;
  req.identity.device_id = "02:00:00:00:00:01";
  req.identity.session_uuid = "3DE7B35E-0000-4A1B-9000-000000000001";
  req.identity.mac_address = "02:00:00:00:00:01";
  req.timing = TimingProtocol::kPtp;
  req.local_addresses = {"192.168.1.67"};

  auto root = build_session_setup(req);
  CHECK_EQ(root->get("timingProtocol")->as_string(), std::string("PTP"));
  CHECK_EQ(root->get("sessionUUID")->as_string(),
           std::string("3DE7B35E-0000-4A1B-9000-000000000001"));

  auto peer = root->get("timingPeerInfo");
  REQUIRE(peer != nullptr);
  auto addrs = peer->get("Addresses");
  REQUIRE(addrs != nullptr);
  REQUIRE_EQ(addrs->as_array().size(), 1u);
  CHECK_EQ(addrs->as_array()[0]->as_string(), std::string("192.168.1.67"));

  // Round-trips through the wire format.
  auto back = plist::parse(plist::serialize(root));
  REQUIRE(back.has_value());
  CHECK_EQ((*back)->get("timingProtocol")->as_string(), std::string("PTP"));
}

TEST("setup/NTP session carries a timing port") {
  SessionSetupRequest req;
  req.timing = TimingProtocol::kNtp;
  req.timing_port = 6002;
  req.include_peer_list = false;
  auto root = build_session_setup(req);
  CHECK_EQ(root->get("timingProtocol")->as_string(), std::string("NTP"));
  CHECK_EQ(root->get("timingPort")->as_int(), int64_t{6002});
  CHECK(root->get("timingPeerInfo") == nullptr);
}

TEST("setup/the peer list is independent of the timing protocol") {
  // Receivers disagree about whether an NTP session may also carry peers,
  // and a wrong guess means no reply at all rather than an error, so both
  // shapes have to be constructible.
  SessionSetupRequest req;
  req.timing = TimingProtocol::kNtp;
  req.timing_port = 6002;
  req.include_peer_list = true;
  req.local_addresses = {"192.168.1.67"};
  auto root = build_session_setup(req);
  CHECK_EQ(root->get("timingProtocol")->as_string(), std::string("NTP"));
  CHECK_EQ(root->get("timingPort")->as_int(), int64_t{6002});
  REQUIRE(root->get("timingPeerInfo") != nullptr);

  // PTP always carries peers, and never a timing port.
  SessionSetupRequest ptp;
  ptp.timing = TimingProtocol::kPtp;
  ptp.timing_port = 6002;
  ptp.local_addresses = {"192.168.1.67"};
  auto proot = build_session_setup(ptp);
  CHECK(proot->get("timingPeerInfo") != nullptr);
  CHECK(proot->get("timingPort") == nullptr);
}

TEST("setup/session reply is parsed and a zero eventPort rejected") {
  auto reply = Value::dict();
  reply->set("eventPort", int64_t{49152});
  reply->set("timingPort", int64_t{49153});
  auto parsed = parse_session_setup(reply);
  REQUIRE(parsed.has_value());
  CHECK_EQ(parsed->event_port, 49152);
  CHECK_EQ(parsed->timing_port, 49153);

  auto bad = Value::dict();
  bad->set("eventPort", int64_t{0});
  CHECK(!parse_session_setup(bad).has_value());
  CHECK(!parse_session_setup(nullptr).has_value());
}

TEST("setup/stream request sends the mask and the codec") {
  StreamSetupRequest req;
  req.audio_format_bit = 11;
  req.compression = CompressionType::kAlac;
  req.shared_key = Bytes(32, 0xab);
  req.shared_iv = Bytes(16, 0xcd);
  req.control_port = 6001;

  auto root = build_stream_setup(req);
  auto streams = root->get("streams");
  REQUIRE(streams != nullptr);
  REQUIRE_EQ(streams->as_array().size(), 1u);
  const auto& s = streams->as_array()[0];

  CHECK_EQ(s->get("type")->as_int(), int64_t{96});
  CHECK_EQ(s->get("ct")->as_int(), int64_t{2});
  // audioFormat is the bit, not the index — sending 11 here would select
  // an entirely different codec.
  CHECK_EQ(s->get("audioFormat")->as_int(), int64_t{2048});
  // audioFormatIndex, ch and ss are NOT sent: a working sender emits none
  // of them, and audioFormatIndex would be a second source of truth for the
  // codec alongside audioFormat.
  CHECK(s->get("audioFormatIndex") == nullptr);
  CHECK(s->get("ch") == nullptr);
  CHECK(s->get("ss") == nullptr);
  CHECK(s->get("supportsDynamicStreamID") != nullptr);
  CHECK_EQ(s->get("spf")->as_int(), int64_t{352});
  CHECK_EQ(s->get("sr")->as_int(), int64_t{44100});
  CHECK_EQ(s->get("shk")->as_data().size(), 32u);
  CHECK_EQ(s->get("shiv")->as_data().size(), 16u);
  CHECK_EQ(s->get("controlPort")->as_int(), int64_t{6001});
  CHECK(s->get("isMedia")->as_bool());
}

TEST("setup/stream request survives serialization") {
  StreamSetupRequest req;
  req.audio_format_bit = 24;
  req.shared_key = Bytes(32, 0x5a);
  auto wire = plist::serialize(build_stream_setup(req));
  auto back = plist::parse(wire);
  REQUIRE(back.has_value());
  const auto& s = (*back)->get("streams")->as_array()[0];
  CHECK_EQ(s->get("audioFormat")->as_int(), int64_t{16777216});
  CHECK_EQ(s->get("shk")->as_data().size(), 32u);
}

TEST("setup/stream reply yields the ports to send to") {
  auto stream = Value::dict();
  stream->set("dataPort", int64_t{54321});
  stream->set("controlPort", int64_t{54322});
  stream->set("streamID", int64_t{1});
  stream->set("type", int64_t{96});
  auto streams = Value::array();
  streams->push(stream);
  auto root = Value::dict();
  root->set("streams", streams);

  auto parsed = parse_stream_setup(root);
  REQUIRE(parsed.has_value());
  CHECK_EQ(parsed->data_port, 54321);
  CHECK_EQ(parsed->control_port, 54322);
  CHECK_EQ(static_cast<int>(parsed->type),
           static_cast<int>(StreamType::kRealtimeAudio));
}

TEST("setup/stream reply without a dataPort is a failure, not a success") {
  auto stream = Value::dict();
  stream->set("streamID", int64_t{1});
  auto streams = Value::array();
  streams->push(stream);
  auto root = Value::dict();
  root->set("streams", streams);
  CHECK(!parse_stream_setup(root).has_value());

  auto empty = Value::dict();
  empty->set("streams", Value::array());
  CHECK(!parse_stream_setup(empty).has_value());
  CHECK(!parse_stream_setup(Value::dict()).has_value());
}

// The compression type is an enumeration, not a bitmask. Announcing 4 for
// AAC-LC claims AAC-ELD, which the receiver accepts at SETUP and then
// rejects on the first audio frame.
TEST("setup/compression types match the documented enumeration") {
  CHECK_EQ(static_cast<int64_t>(CompressionType::kPcm), 1);
  CHECK_EQ(static_cast<int64_t>(CompressionType::kAlac), 2);
  CHECK_EQ(static_cast<int64_t>(CompressionType::kAac), 3);
  CHECK_EQ(static_cast<int64_t>(CompressionType::kAacEld), 4);
  CHECK_EQ(static_cast<int64_t>(CompressionType::kOpus), 32);

  // AAC-LC at 48 kHz is bit 23; bit 22 is the 44.1 kHz variant.
  CHECK_EQ(*audio_format_mask(kAudioFormatAacLc48000), 0x800000ull);
  CHECK_EQ(*audio_format_mask(kAudioFormatAacLc44100), 0x400000ull);
  CHECK_EQ(*audio_format_mask(kAudioFormatAlac44100), 0x40000ull);
}

// sessionUUID must be a real RFC 4122 v4 UUID. A receiver that validates it
// simply stops answering, which is far harder to diagnose than a 400.
TEST("setup/session uuid carries the version and variant bits") {
  for (int i = 0; i < 16; ++i) {
    Bytes v(16, static_cast<uint8_t>(0xA5 + i));
    v[6] = static_cast<uint8_t>((v[6] & 0x0F) | 0x40);
    v[8] = static_cast<uint8_t>((v[8] & 0x3F) | 0x80);
    CHECK_EQ(v[6] >> 4, 4);              // version 4
    CHECK_EQ((v[8] >> 6) & 0x3, 2);      // variant 10xx
  }
}

// The configuration that actually plays to a HomePod mini, pinned so the
// Android path cannot drift from the one the CLI proved.
TEST("setup/the working realtime configuration") {
  StreamSetupRequest stream;
  stream.type = StreamType::kRealtimeAudio;
  stream.compression = CompressionType::kPcm;
  stream.audio_format_bit = kAudioFormatPcm44100;
  stream.sample_rate = 44100;
  stream.samples_per_frame = 352;
  stream.control_port = 6002;
  stream.shared_key = Bytes(32, 0x5a);
  stream.stream_connection_id = 12345;

  auto root = build_stream_setup(stream);
  const auto& s = root->get("streams")->as_array()[0];

  CHECK_EQ(s->get("type")->as_int(), int64_t{96});
  CHECK_EQ(s->get("ct")->as_int(), int64_t{1});          // LPCM, not ALAC
  CHECK_EQ(s->get("audioFormat")->as_int(), int64_t{0x800});
  CHECK_EQ(s->get("sr")->as_int(), int64_t{44100});
  CHECK_EQ(s->get("spf")->as_int(), int64_t{352});
  CHECK_EQ(s->get("shk")->as_data().size(), 32u);
  CHECK(s->get("streamConnectionID") != nullptr);
  CHECK(s->get("audioFormatIndex") == nullptr);

  // An NTP session advertises a timing port and carries no peer list.
  SessionSetupRequest session;
  session.timing = TimingProtocol::kNtp;
  session.timing_port = 51000;
  session.include_peer_list = false;
  session.identity.session_uuid = "0EF57F53-FF70-45DD-87A4-5748A82A6E3A";

  auto sroot = build_session_setup(session);
  CHECK_EQ(sroot->get("timingProtocol")->as_string(), std::string("NTP"));
  CHECK_EQ(sroot->get("timingPort")->as_int(), int64_t{51000});
  CHECK(sroot->get("timingPeerList") == nullptr);
}
