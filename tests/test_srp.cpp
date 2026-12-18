// Exercises the SRP client against a reference server implemented here.
// A matching bug on both sides would hide, so the structural assertions
// (sizes, rejection of bad inputs, wrong-password failure) matter as much as
// the happy path.
#include <openssl/bn.h>

#include <memory>

#include "core/airplay/crypto/primitives.h"
#include "core/airplay/crypto/srp.h"
#include "tests/test_harness.h"

using namespace resonate;
using namespace resonate::crypto;

namespace {

const uint8_t kN[384] = {
#include "core/airplay/crypto/srp_group_3072.inc"
};

struct BnFree {
  void operator()(BIGNUM* p) const { BN_clear_free(p); }
};
struct CtxFree {
  void operator()(BN_CTX* p) const { BN_CTX_free(p); }
};
using Bn = std::unique_ptr<BIGNUM, BnFree>;

Bytes pad(const BIGNUM* n) {
  Bytes out(384, 0);
  BN_bn2binpad(n, out.data(), 384);
  return out;
}

// Reference SRP-6a verifier (the role the HomePod plays).
struct RefServer {
  std::unique_ptr<BN_CTX, CtxFree> ctx{BN_CTX_new()};
  Bn N, g, v, b, B;
  Bytes salt, session_key, m2;

  void setup(const std::string& user, const std::string& pass,
             const Bytes& fixed_salt, const Bytes& fixed_b) {
    N.reset(BN_bin2bn(kN, 384, nullptr));
    g.reset(BN_new());
    BN_set_word(g.get(), 5);
    salt = fixed_salt;

    Bytes inner;
    put_str(inner, user);
    put_u8(inner, ':');
    put_str(inner, pass);
    Bn x(BN_bin2bn(sha512({salt, sha512(inner)}).data(), 64, nullptr));

    v.reset(BN_new());
    BN_mod_exp(v.get(), g.get(), x.get(), N.get(), ctx.get());

    Bn k(BN_bin2bn(sha512({pad(N.get()), pad(g.get())}).data(), 64, nullptr));
    b.reset(BN_bin2bn(fixed_b.data(), static_cast<int>(fixed_b.size()), nullptr));

    Bn kv(BN_new()), gb(BN_new());
    BN_mod_mul(kv.get(), k.get(), v.get(), N.get(), ctx.get());
    BN_mod_exp(gb.get(), g.get(), b.get(), N.get(), ctx.get());
    B.reset(BN_new());
    BN_mod_add(B.get(), kv.get(), gb.get(), N.get(), ctx.get());
  }

  Bytes public_b() const { return pad(B.get()); }

  // Returns the server's M2 if the client's M1 checks out.
  bool accept(const Bytes& client_a, const Bytes& m1, const std::string& user) {
    Bn A(BN_bin2bn(client_a.data(), static_cast<int>(client_a.size()), nullptr));
    Bn u(BN_bin2bn(sha512({client_a, public_b()}).data(), 64, nullptr));

    Bn vu(BN_new()), avu(BN_new()), S(BN_new());
    BN_mod_exp(vu.get(), v.get(), u.get(), N.get(), ctx.get());
    BN_mod_mul(avu.get(), A.get(), vu.get(), N.get(), ctx.get());
    BN_mod_exp(S.get(), avu.get(), b.get(), N.get(), ctx.get());

    session_key = sha512(pad(S.get()));

    Bytes hn = sha512(pad(N.get()));
    // Minimal-form generator here, padded form for k -- see srp.cpp.
    Bytes hg = sha512(Bytes{5});
    Bytes hx(64);
    for (int i = 0; i < 64; ++i) hx[i] = hn[i] ^ hg[i];
    Bytes ub(user.begin(), user.end());

    Bytes expect = sha512({hx, sha512(ub), salt, client_a, public_b(), session_key});
    if (!constant_time_equal(expect, m1)) return false;
    m2 = sha512({client_a, m1, session_key});
    return true;
  }
};

}  // namespace

TEST("srp/M1 uses the minimal generator, not the padded one") {
  // Pinned against aiohomekit's H_GROUP constant, which is
  // SHA512(PAD(N)) XOR SHA512(0x05). Generic RFC 5054 libraries pad the
  // generator here; HomeKit does not, and receivers reject the padded form
  // with an indistinguishable "authentication" error.
  const Bytes n(kN, kN + 384);
  Bytes h_group_expected = from_hex(
      "b3d63ef6aafb2e9796dae006fe60f20e5326fe1e1c52a502");

  const Bytes hn = sha512(n);
  const Bytes hg = sha512(Bytes{5});
  Bytes h_group(64);
  for (int i = 0; i < 64; ++i) h_group[i] = hn[i] ^ hg[i];

  for (size_t i = 0; i < h_group_expected.size(); ++i) {
    CHECK_EQ(h_group[i], h_group_expected[i]);
  }

  // The padded form must differ, or the test proves nothing.
  Bytes g_padded(384, 0);
  g_padded[383] = 5;
  const Bytes hg_padded = sha512(g_padded);
  CHECK(!constant_time_equal(hg, hg_padded));
}

TEST("srp/k uses the padded generator, unlike M1") {
  // k = SHA512(PAD(N) | PAD(g)), pinned against aiohomekit's CLIENT_K_VALUE.
  const Bytes n(kN, kN + 384);
  Bytes g_padded(384, 0);
  g_padded[383] = 5;
  const Bytes k = sha512({n, g_padded});
  const Bytes expected =
      from_hex("a9c2e2559bf0ebb53f0cbbf62282906bede7f2182f006782");
  for (size_t i = 0; i < expected.size(); ++i) CHECK_EQ(k[i], expected[i]);
}

TEST("srp/full exchange agrees on the session key") {
  const std::string user = SrpClient::kDefaultUsername;
  const std::string pin = "123-45-678";
  const Bytes salt = from_hex("beb25379d1a8581eb5a727673a2441ee");
  const Bytes server_b = from_hex(
      "e487cb59d31ac550471e81f00f6928e01dda08e974a004f49e61f5d105284d20");

  RefServer server;
  server.setup(user, pin, salt, server_b);

  SrpClient client;
  client.begin(user, pin);
  REQUIRE_EQ(client.public_a().size(), 384u);

  REQUIRE(client.set_server(salt, server.public_b()));
  REQUIRE_EQ(client.session_key().size(), 64u);

  REQUIRE(server.accept(client.public_a(), client.proof_m1(), user));
  CHECK(constant_time_equal(client.session_key(), server.session_key));
  CHECK(client.verify_server_proof(server.m2));
}

TEST("srp/wrong pin produces a different key and fails M1") {
  const std::string user = SrpClient::kDefaultUsername;
  const Bytes salt = crypto::random_bytes(16);
  const Bytes server_b = crypto::random_bytes(32);

  RefServer server;
  server.setup(user, "111-11-111", salt, server_b);

  SrpClient client;
  client.begin(user, "222-22-222");
  REQUIRE(client.set_server(salt, server.public_b()));

  CHECK(!server.accept(client.public_a(), client.proof_m1(), user));
  CHECK(!constant_time_equal(client.session_key(), server.session_key));
}

TEST("srp/a tampered server proof is rejected") {
  const std::string user = SrpClient::kDefaultUsername;
  const std::string pin = "314-15-926";
  const Bytes salt = crypto::random_bytes(16);
  const Bytes server_b = crypto::random_bytes(32);

  RefServer server;
  server.setup(user, pin, salt, server_b);
  SrpClient client;
  client.begin(user, pin);
  REQUIRE(client.set_server(salt, server.public_b()));
  REQUIRE(server.accept(client.public_a(), client.proof_m1(), user));

  CHECK(client.verify_server_proof(server.m2));
  Bytes tampered = server.m2;
  tampered[0] ^= 0x01;
  CHECK(!client.verify_server_proof(tampered));
  CHECK(!client.verify_server_proof({}));
}

TEST("srp/B congruent to zero mod N is refused") {
  SrpClient client;
  client.begin(SrpClient::kDefaultUsername, "000-00-000");
  // B = N is zero mod N, the classic SRP attack value.
  Bytes b_eq_n(kN, kN + 384);
  CHECK(!client.set_server(crypto::random_bytes(16), b_eq_n));
  // B = 0 likewise.
  CHECK(!client.set_server(crypto::random_bytes(16), Bytes(384, 0)));
}

TEST("srp/empty salt or B is refused") {
  SrpClient client;
  client.begin(SrpClient::kDefaultUsername, "123-45-678");
  CHECK(!client.set_server({}, crypto::random_bytes(384)));
  CHECK(!client.set_server(crypto::random_bytes(16), {}));
}

TEST("srp/A is deterministic for a pinned secret") {
  const Bytes a = crypto::random_bytes(32);
  SrpClient c1, c2;
  c1.begin(SrpClient::kDefaultUsername, "123-45-678", a);
  c2.begin(SrpClient::kDefaultUsername, "123-45-678", a);
  CHECK(constant_time_equal(c1.public_a(), c2.public_a()));

  SrpClient c3;
  c3.begin(SrpClient::kDefaultUsername, "123-45-678");
  CHECK(!constant_time_equal(c1.public_a(), c3.public_a()));
}

TEST("srp/values are padded to the modulus width") {
  CHECK_EQ(SrpClient::modulus_size(), 384u);
  // Run several exchanges; every A must be exactly 384 bytes even when the
  // numeric value happens to be short.
  for (int i = 0; i < 20; ++i) {
    SrpClient c;
    c.begin(SrpClient::kDefaultUsername, "123-45-678");
    CHECK_EQ(c.public_a().size(), 384u);
  }
}
