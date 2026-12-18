#include "core/util/bytes.h"
#include "tests/test_harness.h"

using namespace resonate;

TEST("bytes/put and read round-trip") {
  Bytes b;
  put_u8(b, 0x04);
  put_be16(b, 0x1234);
  put_be32(b, 0xdeadbeef);
  put_le16(b, 0x1001);
  put_be64(b, 0x0102030405060708ull);

  Reader r(b);
  CHECK_EQ(r.u8(), 0x04);
  CHECK_EQ(r.be16(), 0x1234);
  CHECK_EQ(r.be32(), 0xdeadbeefu);
  CHECK_EQ(r.le16(), 0x1001);
  CHECK_EQ(r.be64(), 0x0102030405060708ull);
  CHECK(r.ok());
  CHECK_EQ(r.remaining(), 0u);
}

TEST("bytes/reader latches failure past end") {
  Bytes b{0x01, 0x02};
  Reader r(b);
  CHECK_EQ(r.be16(), 0x0102);
  CHECK(r.ok());
  r.be32();
  CHECK(!r.ok());
  // Once failed it stays failed and returns zeroes rather than reading junk.
  CHECK_EQ(r.u8(), 0);
  CHECK(!r.ok());
}

TEST("bytes/hex round-trip") {
  Bytes b = from_hex("04 00 04 00 09 00 0d 01 00 00");
  REQUIRE_EQ(b.size(), 10u);
  CHECK_EQ(b[0], 0x04);
  CHECK_EQ(b[6], 0x0d);
  CHECK_EQ(hex(b, false), std::string("040004000900" "0d" "010000"));
}

TEST("bytes/constant time equal") {
  CHECK(constant_time_equal(from_hex("aabb"), from_hex("aabb")));
  CHECK(!constant_time_equal(from_hex("aabb"), from_hex("aabc")));
  CHECK(!constant_time_equal(from_hex("aabb"), from_hex("aa")));
}
