#include <map>
#include <string>

#include "core/airplay/dnssd/dns_message.h"
#include "core/airplay/receiver.h"
#include "tests/test_harness.h"

using namespace resonate;
using namespace resonate::dnssd;

namespace {

void add_rr(Bytes& out, const std::string& name, RecordType type,
            const Bytes& rdata, uint32_t ttl = 120) {
  encode_name(out, name);
  put_be16(out, static_cast<uint16_t>(type));
  put_be16(out, 0x0001);
  put_be32(out, ttl);
  put_be16(out, static_cast<uint16_t>(rdata.size()));
  put_bytes(out, rdata);
}

Bytes txt_rdata(const std::vector<std::string>& entries) {
  Bytes out;
  for (const auto& e : entries) {
    put_u8(out, static_cast<uint8_t>(e.size()));
    put_str(out, e);
  }
  return out;
}

// A response shaped like what a HomePod mini actually puts on the wire.
Bytes homepod_response() {
  const std::string kInstance = "Kitchen._airplay._tcp.local";
  const std::string kHost = "Kitchen.local";

  Bytes msg;
  put_be16(msg, 0);
  put_be16(msg, 0x8400);  // response, authoritative
  put_be16(msg, 0);       // questions
  put_be16(msg, 4);       // answers
  put_be16(msg, 0);
  put_be16(msg, 0);

  Bytes ptr;
  encode_name(ptr, kInstance);
  add_rr(msg, "_airplay._tcp.local", RecordType::kPtr, ptr);

  Bytes srv;
  put_be16(srv, 0);      // priority
  put_be16(srv, 0);      // weight
  put_be16(srv, 7000);   // port
  encode_name(srv, kHost);
  add_rr(msg, kInstance, RecordType::kSrv, srv);

  add_rr(msg, kInstance, RecordType::kTxt,
         txt_rdata({
             "deviceid=AA:BB:CC:DD:EE:FF",
             "features=0x4A7FCA00,0xBC354BD0",
             "flags=0x644",
             "model=AudioAccessory5,1",
             "pk=b0ba9f3c1d2e4f5a6b7c8d9e0f1a2b3c",
             "srcvers=690.7.1",
         }));

  add_rr(msg, kHost, RecordType::kA, Bytes{192, 168, 1, 42});
  return msg;
}

}  // namespace

TEST("dns/name encode and decode round-trip") {
  Bytes b;
  encode_name(b, "_airplay._tcp.local");
  size_t pos = 0;
  auto name = decode_name(b.data(), b.size(), pos);
  REQUIRE(name.has_value());
  CHECK_EQ(*name, std::string("_airplay._tcp.local"));
  CHECK_EQ(pos, b.size());
}

TEST("dns/name with a trailing dot encodes the same") {
  Bytes a, b;
  encode_name(a, "Kitchen.local");
  encode_name(b, "Kitchen.local.");
  CHECK_EQ(hex(a, false), hex(b, false));
}

TEST("dns/query has the right header and question") {
  Bytes q = build_query({{kAirplayService, RecordType::kPtr}}, false, 0x1234);
  auto msg = parse(q);
  REQUIRE(msg.has_value());
  CHECK_EQ(msg->id, 0x1234);
  CHECK(!msg->is_response());
  REQUIRE_EQ(msg->questions.size(), 1u);
  CHECK_EQ(msg->questions[0].first, std::string(kAirplayService));
  CHECK_EQ(static_cast<int>(msg->questions[0].second),
           static_cast<int>(RecordType::kPtr));
}

TEST("dns/unicast-response bit sets the class high bit") {
  Bytes qm = build_query({{kAirplayService, RecordType::kPtr}}, false);
  Bytes qu = build_query({{kAirplayService, RecordType::kPtr}}, true);
  CHECK_EQ(qm[qm.size() - 2], 0x00);
  CHECK_EQ(qu[qu.size() - 2], 0x80);
}

TEST("dns/parse a realistic HomePod response") {
  Bytes msg = homepod_response();
  auto parsed = parse(msg);
  REQUIRE(parsed.has_value());
  CHECK(parsed->is_response());
  REQUIRE_EQ(parsed->answers.size(), 4u);

  CHECK_EQ(parsed->answers[0].ptr_target,
           std::string("Kitchen._airplay._tcp.local"));
  CHECK_EQ(parsed->answers[1].srv.port, 7000);
  CHECK_EQ(parsed->answers[1].srv.target, std::string("Kitchen.local"));
  CHECK_EQ(parsed->answers[2].txt.at("model"),
           std::string("AudioAccessory5,1"));
  CHECK_EQ(format_address(parsed->answers[3].address),
           std::string("192.168.1.42"));
}

TEST("dns/compression pointer is followed") {
  // "a.local" written out, then a name that is just a pointer back to it.
  Bytes msg;
  put_be16(msg, 0);
  put_be16(msg, 0x8400);
  put_be16(msg, 0);
  put_be16(msg, 2);
  put_be16(msg, 0);
  put_be16(msg, 0);

  const size_t name_offset = msg.size();
  add_rr(msg, "a.local", RecordType::kA, Bytes{10, 0, 0, 1});

  // Second record whose name is a pointer to the first.
  put_u8(msg, static_cast<uint8_t>(0xc0 | (name_offset >> 8)));
  put_u8(msg, static_cast<uint8_t>(name_offset & 0xff));
  put_be16(msg, static_cast<uint16_t>(RecordType::kA));
  put_be16(msg, 1);
  put_be32(msg, 120);
  put_be16(msg, 4);
  put_bytes(msg, Bytes{10, 0, 0, 2});

  auto parsed = parse(msg);
  REQUIRE(parsed.has_value());
  REQUIRE_EQ(parsed->answers.size(), 2u);
  CHECK_EQ(parsed->answers[1].name, std::string("a.local"));
  CHECK_EQ(format_address(parsed->answers[1].address), std::string("10.0.0.2"));
}

TEST("dns/forward or self pointer is rejected, not looped") {
  // A pointer at offset 0 that points to offset 0 would loop forever.
  Bytes b{0xc0, 0x00};
  size_t pos = 0;
  CHECK(!decode_name(b.data(), b.size(), pos).has_value());

  // Forward pointer.
  Bytes f{0x01, 'a', 0xc0, 0x08};
  pos = 2;
  CHECK(!decode_name(f.data(), f.size(), pos).has_value());
}

TEST("dns/truncated input never reads past the end") {
  Bytes full = homepod_response();
  // Every prefix of a valid packet must either parse or fail cleanly.
  for (size_t n = 0; n < full.size(); ++n) {
    auto parsed = parse(full.data(), n);
    (void)parsed;  // no crash, no sanitizer report, is the assertion
  }
  CHECK(true);
}

TEST("dns/overstated answer count stops cleanly") {
  Bytes msg = homepod_response();
  msg[6] = 0x00;
  msg[7] = 0x40;  // claim 64 answers
  auto parsed = parse(msg);
  REQUIRE(parsed.has_value());
  CHECK_EQ(parsed->answers.size(), 4u);
}

TEST("airplay/features field parses high and low words") {
  // low=0x4A7FCA00 high=0xBC354BD0 -> high<<32 | low
  const uint64_t f = airplay::parse_features("0x4A7FCA00,0xBC354BD0");
  CHECK_EQ(f & 0xffffffffull, 0x4A7FCA00ull);
  CHECK_EQ(f >> 32, 0xBC354BD0ull);

  // A single word is the low half only.
  CHECK_EQ(airplay::parse_features("0x527FFEE6"), 0x527FFEE6ull);
  CHECK_EQ(airplay::parse_features(""), 0ull);
}

TEST("airplay/merge builds a usable receiver from one packet") {
  auto parsed = parse(homepod_response());
  REQUIRE(parsed.has_value());

  std::map<std::string, airplay::Receiver> map;
  airplay::merge_records(parsed->answers, map);

  REQUIRE_EQ(map.size(), 1u);
  const auto& r = map.begin()->second;
  CHECK_EQ(r.instance_name, std::string("Kitchen"));
  CHECK_EQ(r.address, std::string("192.168.1.42"));
  CHECK_EQ(r.port, 7000);
  CHECK_EQ(r.model, std::string("AudioAccessory5,1"));
  CHECK_EQ(r.device_id, std::string("AA:BB:CC:DD:EE:FF"));
  CHECK(r.is_homepod());
  CHECK(r.usable());
  CHECK(r.supports_airplay2());
}

TEST("airplay/records split across packets still resolve") {
  // SRV+TXT arrive first with no address, then the A record follows.
  Bytes first;
  put_be16(first, 0); put_be16(first, 0x8400);
  put_be16(first, 0); put_be16(first, 1); put_be16(first, 0); put_be16(first, 0);
  Bytes srv;
  put_be16(srv, 0); put_be16(srv, 0); put_be16(srv, 7000);
  encode_name(srv, "Kitchen.local");
  add_rr(first, "Kitchen._airplay._tcp.local", RecordType::kSrv, srv);

  Bytes second;
  put_be16(second, 0); put_be16(second, 0x8400);
  put_be16(second, 0); put_be16(second, 1); put_be16(second, 0); put_be16(second, 0);
  add_rr(second, "Kitchen.local", RecordType::kA, Bytes{10, 0, 0, 7});

  std::map<std::string, airplay::Receiver> map;
  airplay::merge_records(parse(first)->answers, map);
  CHECK(!map.begin()->second.usable());

  airplay::merge_records(parse(second)->answers, map);
  CHECK(map.begin()->second.usable());
  CHECK_EQ(map.begin()->second.address, std::string("10.0.0.7"));
}

TEST("airplay/raop instance name strips the mac prefix") {
  Bytes msg;
  put_be16(msg, 0); put_be16(msg, 0x8400);
  put_be16(msg, 0); put_be16(msg, 1); put_be16(msg, 0); put_be16(msg, 0);
  add_rr(msg, "AABBCCDDEEFF@Kitchen._raop._tcp.local", RecordType::kTxt,
         txt_rdata({"model=AudioAccessory5,1"}));

  std::map<std::string, airplay::Receiver> map;
  airplay::merge_records(parse(msg)->answers, map);
  CHECK_EQ(map.begin()->second.instance_name, std::string("Kitchen"));
}

TEST("airplay/raop advertises features as ft, not features") {
  // Caught against a real Apple TV: the _raop record was parsing as
  // featureless and being reported as AirPlay 1.
  Bytes msg;
  put_be16(msg, 0); put_be16(msg, 0x8400);
  put_be16(msg, 0); put_be16(msg, 1); put_be16(msg, 0); put_be16(msg, 0);
  add_rr(msg, "AABBCCDDEEFF@Bedroom._raop._tcp.local", RecordType::kTxt,
         txt_rdata({"ft=0x4A7FDFD5,0x3C175FDE", "am=AppleTV14,1"}));

  std::map<std::string, airplay::Receiver> map;
  airplay::merge_records(parse(msg)->answers, map);
  const auto& r = map.begin()->second;
  CHECK(r.supports_airplay2());
  CHECK(r.supports_buffered_audio());
  CHECK(r.uses_ptp());
}

TEST("airplay/the same device on _airplay and _raop collapses to one entry") {
  // Every AirPlay device publishes both services, so an un-deduped list
  // shows each speaker twice.
  const std::string kPk = "1f591e44ddfbd43f8be0660ab582e5cc";

  Bytes msg;
  put_be16(msg, 0); put_be16(msg, 0x8400);
  put_be16(msg, 0); put_be16(msg, 6); put_be16(msg, 0); put_be16(msg, 0);

  Bytes srv1;
  put_be16(srv1, 0); put_be16(srv1, 0); put_be16(srv1, 7000);
  encode_name(srv1, "Bedroom.local");
  add_rr(msg, "Bedroom._airplay._tcp.local", RecordType::kSrv, srv1);
  add_rr(msg, "Bedroom._airplay._tcp.local", RecordType::kTxt,
         txt_rdata({"pk=" + kPk, "features=0x4A7FDFD5,0x3C175FDE",
                    "model=AppleTV14,1"}));

  Bytes srv2;
  put_be16(srv2, 0); put_be16(srv2, 0); put_be16(srv2, 7000);
  encode_name(srv2, "Bedroom.local");
  add_rr(msg, "AABBCC@Bedroom._raop._tcp.local", RecordType::kSrv, srv2);
  add_rr(msg, "AABBCC@Bedroom._raop._tcp.local", RecordType::kTxt,
         txt_rdata({"pk=" + kPk, "tp=UDP"}));

  add_rr(msg, "Bedroom.local", RecordType::kA, Bytes{192, 168, 1, 66});

  std::map<std::string, airplay::Receiver> map;
  airplay::merge_records(parse(msg)->answers, map);
  CHECK_EQ(map.size(), 2u);  // two services before dedupe

  auto deduped = airplay::dedupe_by_public_key(map);
  REQUIRE_EQ(deduped.size(), 1u);
  CHECK(deduped[0].supports_airplay2());
  CHECK_EQ(deduped[0].model, std::string("AppleTV14,1"));
  // Keys unique to the RAOP record survive the merge.
  CHECK_EQ(deduped[0].txt.count("tp"), 1u);
}

TEST("airplay/different devices are not collapsed") {
  std::map<std::string, airplay::Receiver> map;
  airplay::Receiver a, b;
  a.service_name = "A._airplay._tcp.local";
  a.pk = "aaaa"; a.address = "192.168.1.66"; a.port = 7000;
  b.service_name = "B._airplay._tcp.local";
  b.pk = "bbbb"; b.address = "192.168.1.67"; b.port = 7000;
  map[a.service_name] = a;
  map[b.service_name] = b;
  CHECK_EQ(airplay::dedupe_by_public_key(map).size(), 2u);
}

TEST("airplay/password and pin flags are read from the status word") {
  airplay::Receiver r;
  r.status_flags = airplay::parse_status_flags("0x80");
  CHECK(r.requires_password());
  r.status_flags = airplay::parse_status_flags("0x8");
  CHECK(r.requires_pin());
  r.status_flags = airplay::parse_status_flags("0x4");
  CHECK(!r.requires_password());
  CHECK(!r.requires_pin());
}
