#include "core/airplay/crypto/primitives.h"
#include "core/airplay/crypto/tlv8.h"
#include "tests/test_harness.h"

using namespace resonate;
using namespace resonate::tlv8;

TEST("tlv8/simple round-trip") {
  Bytes wire = Builder()
                   .add(Tag::kState, uint8_t{1})
                   .add(Tag::kMethod, static_cast<uint8_t>(Method::kPairSetup))
                   .build();
  CHECK_EQ(hex(wire, false), std::string("060101000100"));

  auto p = Parser::parse(wire);
  REQUIRE(p.has_value());
  CHECK_EQ(*p->state(), 1);
  CHECK_EQ(*p->get_u8(Tag::kMethod), 0);
}

TEST("tlv8/value over 255 bytes is fragmented and rejoined") {
  Bytes big = crypto::random_bytes(384);
  Bytes wire = Builder().add(Tag::kPublicKey, big).build();

  // Two items: 255 + 129, each with a 2-byte header.
  CHECK_EQ(wire.size(), 2u + 255u + 2u + 129u);
  CHECK_EQ(wire[0], static_cast<uint8_t>(Tag::kPublicKey));
  CHECK_EQ(wire[1], 255);
  CHECK_EQ(wire[2 + 255], static_cast<uint8_t>(Tag::kPublicKey));
  CHECK_EQ(wire[2 + 255 + 1], 129);

  auto p = Parser::parse(wire);
  REQUIRE(p.has_value());
  auto back = p->get(Tag::kPublicKey);
  REQUIRE(back.has_value());
  CHECK_EQ(back->size(), 384u);
  CHECK(constant_time_equal(*back, big));
}

TEST("tlv8/exactly 255 bytes is one item") {
  Bytes v = crypto::random_bytes(255);
  Bytes wire = Builder().add(Tag::kProof, v).build();
  CHECK_EQ(wire.size(), 257u);
  auto p = Parser::parse(wire);
  REQUIRE(p.has_value());
  CHECK_EQ(p->get(Tag::kProof)->size(), 255u);
}

TEST("tlv8/different tags interleaved are not merged") {
  Bytes wire = Builder()
                   .add(Tag::kSalt, Bytes(16, 0xaa))
                   .add(Tag::kPublicKey, Bytes(32, 0xbb))
                   .add(Tag::kSalt, Bytes(8, 0xcc))
                   .build();
  auto p = Parser::parse(wire);
  REQUIRE(p.has_value());
  // Non-adjacent same-tag items stay separate entries; get() returns the first.
  CHECK_EQ(p->get(Tag::kSalt)->size(), 16u);
  CHECK_EQ(p->get(Tag::kPublicKey)->size(), 32u);
  CHECK_EQ(p->items().size(), 3u);
}

TEST("tlv8/zero length item round-trips") {
  Bytes wire = Builder().add_separator().build();
  CHECK_EQ(wire.size(), 2u);
  auto p = Parser::parse(wire);
  REQUIRE(p.has_value());
  CHECK(p->has(Tag::kSeparator));
  CHECK(p->get(Tag::kSeparator)->empty());
}

TEST("tlv8/truncated item is rejected") {
  CHECK(!Parser::parse(from_hex("06")).has_value());
  CHECK(!Parser::parse(from_hex("0604 0102")).has_value());  // says 4, has 2
}

TEST("tlv8/error tag surfaces") {
  Bytes wire = Builder()
                   .add(Tag::kState, uint8_t{4})
                   .add(Tag::kError, static_cast<uint8_t>(Error::kAuthentication))
                   .build();
  auto p = Parser::parse(wire);
  REQUIRE(p.has_value());
  REQUIRE(p->error().has_value());
  CHECK_EQ(static_cast<int>(*p->error()),
           static_cast<int>(Error::kAuthentication));
}

TEST("tlv8/identifier survives as a string") {
  Bytes wire = Builder().add(Tag::kIdentifier, std::string("Pixel-Fold")).build();
  auto p = Parser::parse(wire);
  REQUIRE(p.has_value());
  CHECK_EQ(p->get_string(Tag::kIdentifier), std::string("Pixel-Fold"));
}

TEST("tlv8/missing tag returns nullopt not garbage") {
  auto p = Parser::parse(Builder().add(Tag::kState, uint8_t{1}).build());
  REQUIRE(p.has_value());
  CHECK(!p->get(Tag::kSignature).has_value());
  CHECK(!p->get_u8(Tag::kSignature).has_value());
  CHECK(p->get_string(Tag::kSignature).empty());
}
