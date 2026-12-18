#include "core/airplay/crypto/primitives.h"
#include "core/airplay/rtsp/plist.h"
#include "tests/test_harness.h"

using namespace resonate;
using namespace resonate::plist;

TEST("plist/header and trailer are well formed") {
  auto root = Value::dict();
  root->set("x", int64_t{1});
  Bytes out = serialize(root);
  REQUIRE(out.size() > 40u);
  CHECK_EQ(std::string(out.begin(), out.begin() + 8), std::string("bplist00"));
  // Trailer is exactly 32 bytes; offset and ref sizes must be sane.
  CHECK(out[out.size() - 26] >= 1);  // offset size
  CHECK(out[out.size() - 25] >= 1);  // ref size
}

TEST("plist/scalar round-trips") {
  auto root = Value::dict();
  root->set("flag_true", true);
  root->set("flag_false", false);
  root->set("small", int64_t{7});
  root->set("medium", int64_t{70000});
  root->set("big", int64_t{4294967296ll});
  root->set("negative", int64_t{-12345});
  root->set("text", "HomePod mini");
  root->set("blob", Bytes{0xde, 0xad, 0xbe, 0xef});
  root->set("ratio", Value::real(0.5));

  auto parsed = parse(serialize(root));
  REQUIRE(parsed.has_value());
  auto d = *parsed;
  REQUIRE_EQ(static_cast<int>(d->type()), static_cast<int>(Type::kDict));

  CHECK(d->get("flag_true")->as_bool());
  CHECK(!d->get("flag_false")->as_bool());
  CHECK_EQ(d->get("small")->as_int(), int64_t{7});
  CHECK_EQ(d->get("medium")->as_int(), int64_t{70000});
  CHECK_EQ(d->get("big")->as_int(), int64_t{4294967296ll});
  CHECK_EQ(d->get("negative")->as_int(), int64_t{-12345});
  CHECK_EQ(d->get("text")->as_string(), std::string("HomePod mini"));
  CHECK_EQ(d->get("blob")->as_data().size(), 4u);
  CHECK_EQ(d->get("ratio")->as_real(), 0.5);
}

TEST("plist/nested dict and array round-trip") {
  auto stream = Value::dict();
  stream->set("type", int64_t{96});
  stream->set("audioFormat", int64_t{0x40000});
  stream->set("latencyMin", int64_t{11025});

  auto streams = Value::array();
  streams->push(stream);

  auto root = Value::dict();
  root->set("streams", streams);
  root->set("deviceID", "AA:BB:CC:DD:EE:FF");

  auto parsed = parse(serialize(root));
  REQUIRE(parsed.has_value());
  auto arr = (*parsed)->get("streams");
  REQUIRE(arr != nullptr);
  REQUIRE_EQ(static_cast<int>(arr->type()), static_cast<int>(Type::kArray));
  REQUIRE_EQ(arr->as_array().size(), 1u);
  CHECK_EQ(arr->as_array()[0]->get("type")->as_int(), int64_t{96});
  CHECK_EQ(arr->as_array()[0]->get("latencyMin")->as_int(), int64_t{11025});
}

TEST("plist/string longer than 14 chars uses the extended count") {
  auto root = Value::dict();
  const std::string long_name(200, 'a');
  root->set("name", long_name.c_str());
  auto parsed = parse(serialize(root));
  REQUIRE(parsed.has_value());
  CHECK_EQ((*parsed)->get("name")->as_string().size(), 200u);
}

TEST("plist/large data blob round-trips") {
  auto root = Value::dict();
  Bytes blob = crypto::random_bytes(5000);
  root->set("ekey", blob);
  auto parsed = parse(serialize(root));
  REQUIRE(parsed.has_value());
  CHECK(constant_time_equal((*parsed)->get("ekey")->as_data(), blob));
}

TEST("plist/non-ascii strings survive as utf-8") {
  auto root = Value::dict();
  root->set("name", "Küche HomePod");
  auto parsed = parse(serialize(root));
  REQUIRE(parsed.has_value());
  CHECK_EQ((*parsed)->get("name")->as_string(), std::string("Küche HomePod"));
}

TEST("plist/set replaces rather than duplicating a key") {
  auto root = Value::dict();
  root->set("x", int64_t{1});
  root->set("x", int64_t{2});
  CHECK_EQ(root->entries().size(), 1u);
  auto parsed = parse(serialize(root));
  REQUIRE(parsed.has_value());
  CHECK_EQ((*parsed)->get("x")->as_int(), int64_t{2});
}

TEST("plist/missing key returns null not a crash") {
  auto root = Value::dict();
  root->set("x", int64_t{1});
  auto parsed = parse(serialize(root));
  REQUIRE(parsed.has_value());
  CHECK((*parsed)->get("nope") == nullptr);
}

TEST("plist/garbage and truncation are rejected") {
  CHECK(!parse(Bytes{}).has_value());
  CHECK(!parse(Bytes(40, 0)).has_value());        // right size, wrong magic
  CHECK(!parse(from_hex("62706c6973743030")).has_value());  // magic only

  auto root = Value::dict();
  root->set("x", int64_t{1});
  Bytes good = serialize(root);
  for (size_t n = 8; n < good.size(); ++n) {
    parse(good.data(), n);  // must not crash or read out of bounds
  }
  CHECK(true);
}

TEST("plist/corrupt offset table is rejected") {
  auto root = Value::dict();
  root->set("x", int64_t{1});
  Bytes b = serialize(root);
  // Point the object count at something absurd.
  b[b.size() - 24] = 0xff;
  b[b.size() - 17] = 0xff;
  CHECK(!parse(b).has_value());
}

TEST("plist/describe renders a readable tree") {
  auto root = Value::dict();
  root->set("name", "Kitchen");
  root->set("port", int64_t{7000});
  const std::string s = describe(root);
  CHECK(s.find("name") != std::string::npos);
  CHECK(s.find("7000") != std::string::npos);
}

// Apple writes dictionary keys sorted, and a receiver that binary-searches
// the key array depends on it. Insertion order produces a plist that parses
// but whose fields cannot be found.
TEST("plist/dictionary keys are written in sorted order") {
  auto d = Value::dict();
  d->set("zebra", Value::string("z"));
  d->set("alpha", Value::string("a"));
  d->set("middle", Value::string("m"));

  const Bytes wire = serialize(d);
  auto parsed = parse(wire);
  REQUIRE(parsed.has_value());
  const auto& back = *parsed;

  // Round-trip keeps every key reachable...
  CHECK_EQ(back->get("alpha")->as_string(), std::string("a"));
  CHECK_EQ(back->get("middle")->as_string(), std::string("m"));
  CHECK_EQ(back->get("zebra")->as_string(), std::string("z"));

  // ...and the key order on the wire is sorted, not as inserted.
  const auto& entries = back->entries();
  REQUIRE_EQ(entries.size(), 3u);
  CHECK_EQ(entries[0].first, std::string("alpha"));
  CHECK_EQ(entries[1].first, std::string("middle"));
  CHECK_EQ(entries[2].first, std::string("zebra"));
}
