#include "core/airplay/crypto/primitives.h"
#include "core/airplay/rtsp/rtsp_client.h"
#include "tests/test_harness.h"

using namespace resonate;
using namespace resonate::rtsp;

namespace {
std::string as_text(const Bytes& b) { return std::string(b.begin(), b.end()); }
}  // namespace

TEST("rtsp/request serializes with CSeq and content length") {
  Request req;
  req.method = "POST";
  req.uri = "/pair-setup";
  req.headers["Content-Type"] = "application/octet-stream";
  req.body = Bytes{1, 2, 3, 4};

  const std::string wire = as_text(req.serialize(7));
  CHECK(wire.rfind("POST /pair-setup RTSP/1.0\r\n", 0) == 0);
  CHECK(wire.find("CSeq: 7\r\n") != std::string::npos);
  CHECK(wire.find("Content-Length: 4\r\n") != std::string::npos);
  CHECK(wire.find("\r\n\r\n") != std::string::npos);
  CHECK_EQ(wire.size(), wire.find("\r\n\r\n") + 4 + 4);
}

TEST("rtsp/request without a body omits content length") {
  Request req;
  req.method = "GET";
  req.uri = "/info";
  CHECK(as_text(req.serialize(1)).find("Content-Length") == std::string::npos);
}

TEST("rtsp/response parses status, headers and body") {
  const std::string raw =
      "RTSP/1.0 200 OK\r\n"
      "CSeq: 3\r\n"
      "Content-Type: application/x-apple-binary-plist\r\n"
      "Content-Length: 5\r\n"
      "\r\n"
      "hello";
  const Bytes b(raw.begin(), raw.end());
  size_t consumed = 0;
  auto resp = Response::parse(b.data(), b.size(), &consumed);
  REQUIRE(resp.has_value());
  CHECK_EQ(resp->status, 200);
  CHECK_EQ(resp->reason, std::string("OK"));
  CHECK(resp->ok());
  CHECK_EQ(resp->header("Content-Type"),
           std::string("application/x-apple-binary-plist"));
  // Header lookup is case-insensitive.
  CHECK_EQ(resp->header("content-type"), resp->header("CONTENT-TYPE"));
  CHECK_EQ(as_text(resp->body), std::string("hello"));
  CHECK_EQ(consumed, b.size());
}

TEST("rtsp/incomplete response asks for more data") {
  const std::string partial = "RTSP/1.0 200 OK\r\nCSeq: 1\r\n";
  const Bytes b(partial.begin(), partial.end());
  CHECK(!Response::parse(b.data(), b.size(), nullptr).has_value());

  // Headers complete but body short.
  const std::string short_body =
      "RTSP/1.0 200 OK\r\nContent-Length: 10\r\n\r\nabc";
  const Bytes b2(short_body.begin(), short_body.end());
  CHECK(!Response::parse(b2.data(), b2.size(), nullptr).has_value());
}

TEST("rtsp/pipelined responses are consumed one at a time") {
  const std::string raw =
      "RTSP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nAA"
      "RTSP/1.0 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
  const Bytes b(raw.begin(), raw.end());

  size_t consumed = 0;
  auto first = Response::parse(b.data(), b.size(), &consumed);
  REQUIRE(first.has_value());
  CHECK_EQ(first->status, 200);
  CHECK_EQ(as_text(first->body), std::string("AA"));

  auto second = Response::parse(b.data() + consumed, b.size() - consumed, nullptr);
  REQUIRE(second.has_value());
  CHECK_EQ(second->status, 403);
  CHECK(!second->ok());
}

TEST("rtsp/error status is not ok") {
  const std::string raw = "RTSP/1.0 470 Connection Authorization Required\r\n"
                          "Content-Length: 0\r\n\r\n";
  const Bytes b(raw.begin(), raw.end());
  auto resp = Response::parse(b.data(), b.size(), nullptr);
  REQUIRE(resp.has_value());
  CHECK_EQ(resp->status, 470);
  CHECK(!resp->ok());
}

// --- encrypted record layer -------------------------------------------------

TEST("encrypted channel/round-trips through a paired peer") {
  const Bytes k1 = crypto::random_bytes(32);
  const Bytes k2 = crypto::random_bytes(32);
  // The peer's write key is our read key and vice versa.
  EncryptedChannel us(k1, k2);
  EncryptedChannel them(k2, k1);

  const Bytes msg(300, 'x');
  Bytes received;
  const Bytes sealed = us.seal(msg);
  REQUIRE(them.open(sealed.data(), sealed.size(), &received));
  CHECK(constant_time_equal(received, msg));
}

TEST("encrypted channel/splits payloads over 1024 bytes into records") {
  const Bytes k1 = crypto::random_bytes(32), k2 = crypto::random_bytes(32);
  EncryptedChannel us(k1, k2);
  EncryptedChannel them(k2, k1);

  const Bytes msg = crypto::random_bytes(2500);
  const Bytes sealed = us.seal(msg);
  // 3 records: 1024 + 1024 + 452, each with 2 bytes length and 16 bytes tag.
  CHECK_EQ(sealed.size(), 2500u + 3 * 18);

  Bytes received;
  REQUIRE(them.open(sealed.data(), sealed.size(), &received));
  CHECK(constant_time_equal(received, msg));
}

TEST("encrypted channel/reassembles records split across reads") {
  const Bytes k1 = crypto::random_bytes(32), k2 = crypto::random_bytes(32);
  EncryptedChannel us(k1, k2);
  EncryptedChannel them(k2, k1);

  const Bytes msg = crypto::random_bytes(1500);
  const Bytes sealed = us.seal(msg);

  // Deliver one byte at a time, the worst case a TCP stream can produce.
  Bytes received;
  for (size_t i = 0; i < sealed.size(); ++i) {
    REQUIRE(them.open(sealed.data() + i, 1, &received));
  }
  CHECK(constant_time_equal(received, msg));
}

TEST("encrypted channel/counter advances so records are not replayable") {
  const Bytes k1 = crypto::random_bytes(32), k2 = crypto::random_bytes(32);
  EncryptedChannel us(k1, k2);
  EncryptedChannel them(k2, k1);

  const Bytes msg = Bytes{'h', 'i'};
  const Bytes first = us.seal(msg);
  const Bytes second = us.seal(msg);
  // Same plaintext, different ciphertext: the nonce counter moved.
  CHECK(!constant_time_equal(first, second));

  Bytes received;
  REQUIRE(them.open(first.data(), first.size(), &received));
  // Replaying the first record now fails, because the reader expects nonce 1.
  received.clear();
  CHECK(!them.open(first.data(), first.size(), &received));
}

TEST("encrypted channel/tampered record is rejected") {
  const Bytes k1 = crypto::random_bytes(32), k2 = crypto::random_bytes(32);
  EncryptedChannel us(k1, k2);
  EncryptedChannel them(k2, k1);

  Bytes sealed = us.seal(crypto::random_bytes(64));
  sealed[10] ^= 0x01;
  Bytes received;
  CHECK(!them.open(sealed.data(), sealed.size(), &received));
}

TEST("encrypted channel/length prefix is authenticated") {
  const Bytes k1 = crypto::random_bytes(32), k2 = crypto::random_bytes(32);
  EncryptedChannel us(k1, k2);
  EncryptedChannel them(k2, k1);

  Bytes sealed = us.seal(crypto::random_bytes(64));
  // Change the declared length; the AAD no longer matches so it must fail
  // rather than silently re-cutting the stream.
  sealed[0] = static_cast<uint8_t>(sealed[0] - 1);
  Bytes received;
  CHECK(!them.open(sealed.data(), sealed.size(), &received));
}

TEST("rtsp/connect to an unreachable address fails cleanly") {
  RtspClient c;
  // 198.51.100.0/24 is TEST-NET-2, guaranteed unroutable.
  CHECK(!c.connect("198.51.100.7", 7000, 300));
  CHECK(!c.connected());
  CHECK(!c.last_error().empty());
}

TEST("rtsp/exchange without a connection reports not connected") {
  RtspClient c;
  Request req;
  req.method = "GET";
  req.uri = "/info";
  CHECK(!c.exchange(req).has_value());
  CHECK_EQ(c.last_error(), std::string("not connected"));
}

TEST("rtsp/pair-verify without an identity refuses before touching the socket") {
  RtspClient c;
  crypto::PairingIdentity empty;
  CHECK_EQ(std::string(to_string(c.pair_verify(empty))),
           std::string("pairing-required"));
}
