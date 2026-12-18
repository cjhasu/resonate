// Primitives, plus a full pair-setup and pair-verify handshake driven against
// a reference accessory implemented here. The reference side is written from
// the HAP message definitions independently of the client, so a mismatch in
// labels, nonces or signed blobs shows up as a failure rather than silently
// agreeing.
#include <openssl/bn.h>

#include <memory>

#include "core/airplay/crypto/pairing.h"
#include "core/airplay/crypto/primitives.h"
#include "core/airplay/crypto/srp.h"
#include "core/airplay/crypto/tlv8.h"
#include "tests/test_harness.h"

using namespace resonate;
using namespace resonate::crypto;
using resonate::tlv8::Tag;

// ---------------------------------------------------------------------------
// primitives
// ---------------------------------------------------------------------------

TEST("crypto/sha512 known answer") {
  // SHA-512("abc")
  CHECK_EQ(hex(sha512(Bytes{'a', 'b', 'c'}), false),
           std::string("ddaf35a193617aba cc417349ae204131 12e6fa4e89a97ea2 "
                       "0a9eeee64b55d39a 2192992a274fc1a8 36ba3c23a3feebbd "
                       "454d4423643ce80e 2a9ac94fa54ca49f")
               .substr(0, 0) +
               "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d3"
               "9a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54c"
               "a49f");
}

TEST("crypto/hkdf is deterministic and length-correct") {
  const Bytes ikm = from_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
  const Bytes salt = from_hex("000102030405060708090a0b0c");
  const Bytes info = from_hex("f0f1f2f3f4f5f6f7f8f9");

  const Bytes a = hkdf_sha512(salt, ikm, info, 32);
  const Bytes b = hkdf_sha512(salt, ikm, info, 32);
  REQUIRE_EQ(a.size(), 32u);
  CHECK(constant_time_equal(a, b));

  CHECK_EQ(hkdf_sha512(salt, ikm, info, 64).size(), 64u);
  // Changing any input changes the output.
  CHECK(!constant_time_equal(a, hkdf_sha512(salt, ikm, from_hex("ff"), 32)));
  CHECK(!constant_time_equal(a, hkdf_sha512(from_hex("ff"), ikm, info, 32)));
}

TEST("crypto/x25519 both sides agree") {
  auto alice = x25519_generate();
  auto bob = x25519_generate();
  REQUIRE_EQ(alice.public_key.size(), 32u);
  REQUIRE_EQ(alice.secret.size(), 32u);

  auto s1 = x25519_shared_secret(alice.secret, bob.public_key);
  auto s2 = x25519_shared_secret(bob.secret, alice.public_key);
  REQUIRE(s1 && s2);
  CHECK(constant_time_equal(*s1, *s2));
  CHECK_EQ(s1->size(), 32u);
}

TEST("crypto/x25519 rejects wrong-size keys") {
  auto kp = x25519_generate();
  CHECK(!x25519_shared_secret(kp.secret, Bytes(31, 0)).has_value());
  CHECK(!x25519_shared_secret(Bytes(16, 0), kp.public_key).has_value());
}

TEST("crypto/ed25519 sign and verify") {
  auto kp = ed25519_generate();
  REQUIRE_EQ(kp.public_key.size(), 32u);
  const Bytes msg = Bytes{'h', 'e', 'l', 'l', 'o'};

  auto sig = ed25519_sign(kp.seed, msg);
  REQUIRE(sig.has_value());
  CHECK_EQ(sig->size(), 64u);
  CHECK(ed25519_verify(kp.public_key, msg, *sig));

  // Any tampering fails.
  Bytes bad_sig = *sig;
  bad_sig[0] ^= 1;
  CHECK(!ed25519_verify(kp.public_key, msg, bad_sig));
  CHECK(!ed25519_verify(kp.public_key, Bytes{'h', 'e', 'l', 'l', 'p'}, *sig));
  CHECK(!ed25519_verify(ed25519_generate().public_key, msg, *sig));
}

TEST("crypto/ed25519 from seed is deterministic") {
  const Bytes seed = random_bytes(32);
  auto a = ed25519_from_seed(seed);
  auto b = ed25519_from_seed(seed);
  CHECK(constant_time_equal(a.public_key, b.public_key));
}

TEST("crypto/chacha20-poly1305 round-trip and tamper detection") {
  const Bytes key = random_bytes(32);
  const Bytes nonce = build_hap_nonce(std::string("PS-Msg05"));
  const Bytes aad = Bytes{1, 2, 3};
  const Bytes plain = Bytes{'s', 'e', 'c', 'r', 'e', 't'};

  auto sealed = chacha20_poly1305_encrypt(key, nonce, aad, plain);
  REQUIRE(sealed.has_value());
  CHECK_EQ(sealed->size(), plain.size() + 16);

  auto opened = chacha20_poly1305_decrypt(key, nonce, aad, *sealed);
  REQUIRE(opened.has_value());
  CHECK(constant_time_equal(*opened, plain));

  // Wrong key, wrong nonce, wrong aad, flipped bit: all must fail closed.
  CHECK(!chacha20_poly1305_decrypt(random_bytes(32), nonce, aad, *sealed));
  CHECK(!chacha20_poly1305_decrypt(key, build_hap_nonce(std::string("PS-Msg06")),
                                   aad, *sealed));
  CHECK(!chacha20_poly1305_decrypt(key, nonce, Bytes{9}, *sealed));
  Bytes tampered = *sealed;
  tampered[0] ^= 1;
  CHECK(!chacha20_poly1305_decrypt(key, nonce, aad, tampered));
}

TEST("crypto/hap nonce pads the label into the low 8 bytes") {
  const Bytes n = build_hap_nonce(std::string("PV-Msg02"));
  REQUIRE_EQ(n.size(), 12u);
  CHECK_EQ(n[0], 0);
  CHECK_EQ(n[1], 0);
  CHECK_EQ(n[2], 0);
  CHECK_EQ(n[3], 0);
  CHECK_EQ(n[4], 'P');
  CHECK_EQ(n[11], '2');

  const Bytes c = build_hap_nonce(uint64_t{1});
  CHECK_EQ(c[4], 1);   // little-endian counter
  CHECK_EQ(c[11], 0);
}

TEST("crypto/aes-128-ctr is its own inverse") {
  const Bytes key = random_bytes(16);
  const Bytes iv = random_bytes(16);
  const Bytes plain = random_bytes(1000);
  auto ct = aes128_ctr(key, iv, plain);
  REQUIRE(ct.has_value());
  auto pt = aes128_ctr(key, iv, *ct);
  REQUIRE(pt.has_value());
  CHECK(constant_time_equal(*pt, plain));
}

// ---------------------------------------------------------------------------
// reference accessory
// ---------------------------------------------------------------------------
namespace {

const uint8_t kN[384] = {
#include "core/airplay/crypto/srp_group_3072.inc"
};

struct BnFree { void operator()(BIGNUM* p) const { BN_clear_free(p); } };
struct CtxFree { void operator()(BN_CTX* p) const { BN_CTX_free(p); } };
using Bn = std::unique_ptr<BIGNUM, BnFree>;

Bytes pad384(const BIGNUM* n) {
  Bytes out(384, 0);
  BN_bn2binpad(n, out.data(), 384);
  return out;
}

Bytes sb(const std::string& s) { return Bytes(s.begin(), s.end()); }

// An accessory running pair-setup, written from the HAP message definitions.
class RefAccessory {
 public:
  RefAccessory(std::string id, std::string pin)
      : id_(std::move(id)), pin_(std::move(pin)) {
    ltk_ = ed25519_generate();
    salt_ = random_bytes(16);
  }

  const std::string& id() const { return id_; }
  const Bytes& ltpk() const { return ltk_.public_key; }
  const Bytes& session_key() const { return session_key_; }

  // Handles a client message, returns the reply.
  Bytes handle(const Bytes& msg) {
    auto p = tlv8::Parser::parse(msg);
    if (!p) return error_reply(1, tlv8::Error::kUnknown);
    const uint8_t state = p->state().value_or(0);

    if (state == 1) return m2();
    if (state == 3) return m4(*p);
    if (state == 5) return m6(*p);
    return error_reply(state + 1, tlv8::Error::kUnknown);
  }

 private:
  static Bytes error_reply(int state, tlv8::Error e) {
    return tlv8::Builder()
        .add(Tag::kState, static_cast<uint8_t>(state))
        .add(Tag::kError, static_cast<uint8_t>(e))
        .build();
  }

  Bytes m2() {
    N_.reset(BN_bin2bn(kN, 384, nullptr));
    g_.reset(BN_new());
    BN_set_word(g_.get(), 5);

    Bytes inner;
    put_str(inner, SrpClient::kDefaultUsername);
    put_u8(inner, ':');
    put_str(inner, pin_);
    Bn x(BN_bin2bn(sha512({salt_, sha512(inner)}).data(), 64, nullptr));

    v_.reset(BN_new());
    BN_mod_exp(v_.get(), g_.get(), x.get(), N_.get(), ctx_.get());

    Bn k(BN_bin2bn(sha512({pad384(N_.get()), pad384(g_.get())}).data(), 64,
                   nullptr));
    const Bytes b_bytes = random_bytes(32);
    b_.reset(BN_bin2bn(b_bytes.data(), 32, nullptr));

    Bn kv(BN_new()), gb(BN_new());
    BN_mod_mul(kv.get(), k.get(), v_.get(), N_.get(), ctx_.get());
    BN_mod_exp(gb.get(), g_.get(), b_.get(), N_.get(), ctx_.get());
    B_.reset(BN_new());
    BN_mod_add(B_.get(), kv.get(), gb.get(), N_.get(), ctx_.get());

    return tlv8::Builder()
        .add(Tag::kState, uint8_t{2})
        .add(Tag::kSalt, salt_)
        .add(Tag::kPublicKey, pad384(B_.get()))
        .build();
  }

  Bytes m4(const tlv8::Parser& p) {
    auto A = p.get(Tag::kPublicKey);
    auto m1 = p.get(Tag::kProof);
    if (!A || !m1) return error_reply(4, tlv8::Error::kUnknown);

    Bn a(BN_bin2bn(A->data(), static_cast<int>(A->size()), nullptr));
    Bn u(BN_bin2bn(sha512({*A, pad384(B_.get())}).data(), 64, nullptr));
    Bn vu(BN_new()), avu(BN_new()), S(BN_new());
    BN_mod_exp(vu.get(), v_.get(), u.get(), N_.get(), ctx_.get());
    BN_mod_mul(avu.get(), a.get(), vu.get(), N_.get(), ctx_.get());
    BN_mod_exp(S.get(), avu.get(), b_.get(), N_.get(), ctx_.get());
    session_key_ = sha512(pad384(S.get()));

    // Minimal-form generator here, padded form for k -- see srp.cpp.
    Bytes hn = sha512(pad384(N_.get())), hg = sha512(Bytes{5}), hx(64);
    for (int i = 0; i < 64; ++i) hx[i] = hn[i] ^ hg[i];

    Bytes expect = sha512({hx, sha512(sb(SrpClient::kDefaultUsername)), salt_,
                           *A, pad384(B_.get()), session_key_});
    if (!constant_time_equal(expect, *m1)) {
      return error_reply(4, tlv8::Error::kAuthentication);
    }
    client_a_ = *A;
    return tlv8::Builder()
        .add(Tag::kState, uint8_t{4})
        .add(Tag::kProof, sha512({*A, *m1, session_key_}))
        .build();
  }

  Bytes m6(const tlv8::Parser& p) {
    auto sealed = p.get(Tag::kEncryptedData);
    if (!sealed) return error_reply(6, tlv8::Error::kUnknown);

    const Bytes enc_key = hkdf_sha512(sb("Pair-Setup-Encrypt-Salt"),
                                      session_key_,
                                      sb("Pair-Setup-Encrypt-Info"), 32);
    auto plain = chacha20_poly1305_decrypt(
        enc_key, build_hap_nonce(std::string("PS-Msg05")), {}, *sealed);
    if (!plain) return error_reply(6, tlv8::Error::kAuthentication);

    auto sub = tlv8::Parser::parse(*plain);
    if (!sub) return error_reply(6, tlv8::Error::kUnknown);
    auto dev_id = sub->get(Tag::kIdentifier);
    auto dev_ltpk = sub->get(Tag::kPublicKey);
    auto dev_sig = sub->get(Tag::kSignature);
    if (!dev_id || !dev_ltpk || !dev_sig) {
      return error_reply(6, tlv8::Error::kUnknown);
    }

    const Bytes sign_key = hkdf_sha512(sb("Pair-Setup-Controller-Sign-Salt"),
                                       session_key_,
                                       sb("Pair-Setup-Controller-Sign-Info"), 32);
    Bytes info = sign_key;
    put_bytes(info, *dev_id);
    put_bytes(info, *dev_ltpk);
    if (!ed25519_verify(*dev_ltpk, info, *dev_sig)) {
      return error_reply(6, tlv8::Error::kAuthentication);
    }
    saw_controller_ltpk_ = *dev_ltpk;

    const Bytes acc_sign_key = hkdf_sha512(sb("Pair-Setup-Accessory-Sign-Salt"),
                                           session_key_,
                                           sb("Pair-Setup-Accessory-Sign-Info"), 32);
    Bytes acc_info = acc_sign_key;
    put_str(acc_info, id_);
    put_bytes(acc_info, ltk_.public_key);
    auto sig = ed25519_sign(ltk_.seed, acc_info);

    const Bytes sub_tlv = tlv8::Builder()
                              .add(Tag::kIdentifier, id_)
                              .add(Tag::kPublicKey, ltk_.public_key)
                              .add(Tag::kSignature, *sig)
                              .build();
    auto out = chacha20_poly1305_encrypt(
        enc_key, build_hap_nonce(std::string("PS-Msg06")), {}, sub_tlv);

    return tlv8::Builder()
        .add(Tag::kState, uint8_t{6})
        .add(Tag::kEncryptedData, *out)
        .build();
  }

 public:
  Bytes saw_controller_ltpk_;

 private:
  std::string id_, pin_;
  Ed25519KeyPair ltk_;
  Bytes salt_, session_key_, client_a_;
  std::unique_ptr<BN_CTX, CtxFree> ctx_{BN_CTX_new()};
  Bn N_, g_, v_, b_, B_;
};

// An accessory running pair-verify against a known controller.
class RefVerifier {
 public:
  RefVerifier(std::string id, Ed25519KeyPair ltk, Bytes controller_ltpk)
      : id_(std::move(id)),
        ltk_(std::move(ltk)),
        controller_ltpk_(std::move(controller_ltpk)) {}

  Bytes handle(const Bytes& msg) {
    auto p = tlv8::Parser::parse(msg);
    if (!p) return {};
    const uint8_t state = p->state().value_or(0);
    if (state == 1) return m2(*p);
    if (state == 3) return m4(*p);
    return {};
  }

  const Bytes& shared_secret() const { return shared_; }

 private:
  Bytes m2(const tlv8::Parser& p) {
    auto client_pub = p.get(Tag::kPublicKey);
    if (!client_pub) return {};
    client_pub_ = *client_pub;
    ephemeral_ = x25519_generate();

    auto shared = x25519_shared_secret(ephemeral_.secret, client_pub_);
    shared_ = *shared;
    session_key_ = hkdf_sha512(sb("Pair-Verify-Encrypt-Salt"), shared_,
                               sb("Pair-Verify-Encrypt-Info"), 32);

    Bytes info = ephemeral_.public_key;
    put_str(info, id_);
    put_bytes(info, client_pub_);
    auto sig = ed25519_sign(ltk_.seed, info);

    const Bytes sub = tlv8::Builder()
                          .add(Tag::kIdentifier, id_)
                          .add(Tag::kSignature, *sig)
                          .build();
    auto sealed = chacha20_poly1305_encrypt(
        session_key_, build_hap_nonce(std::string("PV-Msg02")), {}, sub);

    return tlv8::Builder()
        .add(Tag::kState, uint8_t{2})
        .add(Tag::kPublicKey, ephemeral_.public_key)
        .add(Tag::kEncryptedData, *sealed)
        .build();
  }

  Bytes m4(const tlv8::Parser& p) {
    auto sealed = p.get(Tag::kEncryptedData);
    if (!sealed) return {};
    auto plain = chacha20_poly1305_decrypt(
        session_key_, build_hap_nonce(std::string("PV-Msg03")), {}, *sealed);
    if (!plain) {
      return tlv8::Builder()
          .add(Tag::kState, uint8_t{4})
          .add(Tag::kError, static_cast<uint8_t>(tlv8::Error::kAuthentication))
          .build();
    }
    auto sub = tlv8::Parser::parse(*plain);
    auto dev_id = sub->get(Tag::kIdentifier);
    auto dev_sig = sub->get(Tag::kSignature);
    if (!dev_id || !dev_sig) return {};

    Bytes info = client_pub_;
    put_bytes(info, *dev_id);
    put_bytes(info, ephemeral_.public_key);
    if (!ed25519_verify(controller_ltpk_, info, *dev_sig)) {
      return tlv8::Builder()
          .add(Tag::kState, uint8_t{4})
          .add(Tag::kError, static_cast<uint8_t>(tlv8::Error::kAuthentication))
          .build();
    }
    return tlv8::Builder().add(Tag::kState, uint8_t{4}).build();
  }

  std::string id_;
  Ed25519KeyPair ltk_;
  Bytes controller_ltpk_, client_pub_, shared_, session_key_;
  X25519KeyPair ephemeral_;
};

}  // namespace

// ---------------------------------------------------------------------------
// handshakes
// ---------------------------------------------------------------------------

TEST("pairing/pair-setup completes against a reference accessory") {
  RefAccessory accessory("AA:BB:CC:DD:EE:FF", "123-45-678");
  PairSetup setup("resonate-zfold", "123-45-678");

  Bytes to_send = setup.start();
  PairResult r = PairResult::kNeedMoreData;
  for (int i = 0; i < 6 && r == PairResult::kNeedMoreData; ++i) {
    const Bytes reply = accessory.handle(to_send);
    r = setup.handle(reply, &to_send);
  }

  REQUIRE_EQ(std::string(to_string(r)), std::string("done"));
  const auto& id = setup.identity();
  CHECK(id.complete());
  CHECK_EQ(id.accessory_id, accessory.id());
  CHECK(constant_time_equal(id.accessory_ltpk, accessory.ltpk()));
  // The accessory saw the same long-term key we kept.
  CHECK(constant_time_equal(accessory.saw_controller_ltpk_, id.ltpk));
}

TEST("pairing/pair-setup with the wrong pin fails at M4") {
  RefAccessory accessory("AA:BB:CC:DD:EE:FF", "123-45-678");
  PairSetup setup("resonate-zfold", "000-00-000");

  Bytes to_send = setup.start();
  PairResult r = PairResult::kNeedMoreData;
  for (int i = 0; i < 6 && r == PairResult::kNeedMoreData; ++i) {
    r = setup.handle(accessory.handle(to_send), &to_send);
  }
  CHECK_EQ(std::string(to_string(r)), std::string("failed"));
  CHECK(!setup.identity().complete());
  CHECK(!setup.error().empty());
}

TEST("pairing/pair-verify completes and derives distinct keys") {
  // First pair, then verify with the resulting identity.
  RefAccessory accessory("AA:BB:CC:DD:EE:FF", "123-45-678");
  PairSetup setup("resonate-zfold", "123-45-678");
  Bytes msg = setup.start();
  PairResult r = PairResult::kNeedMoreData;
  for (int i = 0; i < 6 && r == PairResult::kNeedMoreData; ++i) {
    r = setup.handle(accessory.handle(msg), &msg);
  }
  REQUIRE_EQ(std::string(to_string(r)), std::string("done"));

  auto identity = setup.identity();

  // RefAccessory only exposes the public half of its long-term key, and the
  // verifier needs the secret to sign M2. Swap in a fresh key pair and point
  // the identity at it — pair-verify only cares that the two agree.
  Ed25519KeyPair acc_ltk = ed25519_generate();
  identity.accessory_ltpk = acc_ltk.public_key;

  RefVerifier verifier(identity.accessory_id, acc_ltk, identity.ltpk);
  PairVerify verify(identity);

  Bytes vmsg = verify.start();
  PairResult vr = PairResult::kNeedMoreData;
  for (int i = 0; i < 4 && vr == PairResult::kNeedMoreData; ++i) {
    vr = verify.handle(verifier.handle(vmsg), &vmsg);
  }

  REQUIRE_EQ(std::string(to_string(vr)), std::string("done"));
  const auto& keys = verify.keys();
  CHECK(keys.valid());
  CHECK(constant_time_equal(keys.shared_secret, verifier.shared_secret()));
  // Read and write keys must differ, or the channel is trivially malleable.
  CHECK(!constant_time_equal(keys.read_key, keys.write_key));
  CHECK_EQ(keys.read_key.size(), 32u);
}

TEST("pairing/pair-verify rejects an accessory with the wrong long-term key") {
  auto identity = PairingIdentity::generate("resonate-zfold");
  identity.accessory_id = "AA:BB:CC:DD:EE:FF";
  identity.accessory_ltpk = ed25519_generate().public_key;  // not the real one

  RefVerifier verifier(identity.accessory_id, ed25519_generate(), identity.ltpk);
  PairVerify verify(identity);

  Bytes msg = verify.start();
  PairResult r = verify.handle(verifier.handle(msg), &msg);
  CHECK_EQ(std::string(to_string(r)), std::string("failed"));
  CHECK(verify.error().find("signature") != std::string::npos);
}

TEST("pairing/out-of-order state is rejected") {
  PairSetup setup("resonate-zfold", "123-45-678");
  setup.start();
  Bytes out;
  // Receiver jumps straight to M6.
  const Bytes bogus = tlv8::Builder().add(Tag::kState, uint8_t{6}).build();
  CHECK_EQ(std::string(to_string(setup.handle(bogus, &out))),
           std::string("failed"));
}

TEST("pairing/receiver error tag is surfaced verbatim") {
  PairSetup setup("resonate-zfold", "123-45-678");
  setup.start();
  Bytes out;
  const Bytes err =
      tlv8::Builder()
          .add(Tag::kState, uint8_t{2})
          .add(Tag::kError, static_cast<uint8_t>(tlv8::Error::kBackoff))
          .build();
  CHECK_EQ(std::string(to_string(setup.handle(err, &out))),
           std::string("failed"));
  CHECK(setup.error().find("backoff") != std::string::npos);
}

TEST("pairing/transient M1 sets the flags byte to 0x10, one byte wide") {
  PairSetup setup("resonate", PairSetup::kTransientPin);
  setup.set_transient(true);
  auto p = tlv8::Parser::parse(setup.start());
  REQUIRE(p.has_value());

  auto flags = p->get(Tag::kFlags);
  REQUIRE(flags.has_value());
  // Receivers following pair_ap only recognise the single-byte form; a
  // 4-byte uint32 is ignored and they fall back to a full pairing.
  CHECK_EQ(flags->size(), 1u);
  CHECK_EQ((*flags)[0], 0x10);
  CHECK_EQ(*p->state(), 1);
}

TEST("pairing/non-transient M1 carries no flags tag") {
  PairSetup setup("resonate", "123-45-678");
  auto p = tlv8::Parser::parse(setup.start());
  REQUIRE(p.has_value());
  CHECK(!p->has(Tag::kFlags));
}

TEST("pairing/the transient pin is the specified fixed value") {
  // Screenless receivers cannot display a code, so HomeKit fixes it.
  CHECK_EQ(std::string(PairSetup::kTransientPin), std::string("3939"));
}

TEST("pairing/control keys derive from any shared secret and differ") {
  const Bytes secret = random_bytes(64);
  auto keys = derive_control_keys(secret);
  REQUIRE(keys.valid());
  CHECK_EQ(keys.write_key.size(), 32u);
  CHECK_EQ(keys.read_key.size(), 32u);
  // Read and write must differ, or the channel is trivially malleable.
  CHECK(!constant_time_equal(keys.read_key, keys.write_key));
  CHECK(constant_time_equal(keys.shared_secret, secret));

  // Deterministic, and sensitive to the secret.
  auto again = derive_control_keys(secret);
  CHECK(constant_time_equal(keys.write_key, again.write_key));
  auto other = derive_control_keys(random_bytes(64));
  CHECK(!constant_time_equal(keys.write_key, other.write_key));
}

TEST("pairing/backoff reply surfaces the retry delay") {
  PairSetup setup("resonate", "3939");
  setup.start();
  Bytes out;
  const Bytes reply =
      tlv8::Builder()
          .add(Tag::kState, uint8_t{2})
          .add(Tag::kError, static_cast<uint8_t>(tlv8::Error::kBackoff))
          .add(Tag::kRetryDelay, Bytes{0x2c, 0x01})  // 300 seconds, LE
          .build();
  CHECK_EQ(std::string(to_string(setup.handle(reply, &out))),
           std::string("failed"));
  CHECK(setup.error().find("backoff") != std::string::npos);
  CHECK(setup.error().find("300s") != std::string::npos);
}

TEST("pairing/identity serializes and restores") {
  auto id = PairingIdentity::generate("resonate-zfold");
  id.accessory_id = "AA:BB:CC:DD:EE:FF";
  id.accessory_ltpk = ed25519_generate().public_key;
  REQUIRE(id.complete());

  auto blob = id.serialize();
  auto back = PairingIdentity::deserialize(blob);
  REQUIRE(back.has_value());
  CHECK_EQ(back->device_id, id.device_id);
  CHECK_EQ(back->accessory_id, id.accessory_id);
  CHECK(constant_time_equal(back->ltsk, id.ltsk));
  CHECK(constant_time_equal(back->accessory_ltpk, id.accessory_ltpk));
  CHECK(back->complete());

  // Truncated or corrupt blobs are rejected rather than half-restored.
  CHECK(!PairingIdentity::deserialize(Bytes(blob.begin(), blob.end() - 5)));
  Bytes bad = blob;
  bad[0] = 9;  // wrong version
  CHECK(!PairingIdentity::deserialize(bad));
}

TEST("pairing/hkdf labels produce distinct keys") {
  const Bytes k = random_bytes(64);
  const Bytes setup_key = derive_pair_setup_encryption_key(k);
  const Bytes verify_key = derive_verify_session_key(k);
  REQUIRE_EQ(setup_key.size(), 32u);
  REQUIRE_EQ(verify_key.size(), 32u);
  CHECK(!constant_time_equal(setup_key, verify_key));
}
