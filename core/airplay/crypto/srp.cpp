#define RS_LOG_TAG "srp"

#include "core/airplay/crypto/srp.h"

#include <openssl/bn.h>

#include <memory>

#include "core/airplay/crypto/primitives.h"
#include "core/util/log.h"

namespace resonate::crypto {
namespace {

// RFC 3526 section 4, the 3072-bit MODP group:
//   p = 2^3072 - 2^3008 - 1 + 2^64 * (floor(2^2942 * pi) + 1690314)
// Computed from that definition and checked to be a 3072-bit safe prime.
const uint8_t kModulusN[384] = {
#include "core/airplay/crypto/srp_group_3072.inc"
};

// RFC 5054 pairs this group with generator 5 (not the 2 that RFC 3526 lists
// for IKE). HomeKit follows RFC 5054.
constexpr uint8_t kGenerator = 5;

constexpr size_t kModulusBytes = sizeof(kModulusN);

struct BnDeleter {
  void operator()(BIGNUM* p) const { BN_clear_free(p); }
};
struct BnCtxDeleter {
  void operator()(BN_CTX* p) const { BN_CTX_free(p); }
};
using Bn = std::unique_ptr<BIGNUM, BnDeleter>;
using BnCtx = std::unique_ptr<BN_CTX, BnCtxDeleter>;

Bn bn_from(const Bytes& b) {
  return Bn(BN_bin2bn(b.data(), static_cast<int>(b.size()), nullptr));
}

// Left-pads to the modulus width, as SRP's PAD() requires. Skipping this is
// the classic SRP interop bug: it only shows up when a value happens to have
// a leading zero byte, i.e. about one exchange in 256.
Bytes bn_to_padded(const BIGNUM* n) {
  Bytes out(kModulusBytes, 0);
  BN_bn2binpad(n, out.data(), static_cast<int>(out.size()));
  return out;
}

Bytes xor_bytes(const Bytes& a, const Bytes& b) {
  Bytes out(std::min(a.size(), b.size()));
  for (size_t i = 0; i < out.size(); ++i) out[i] = a[i] ^ b[i];
  return out;
}

}  // namespace

struct SrpClient::Impl {
  BnCtx ctx{BN_CTX_new()};
  Bn N;
  Bn g;
  Bn a;      // client secret
  Bn A;      // client public
};

SrpClient::SrpClient() : impl_(std::make_unique<Impl>()) {
  impl_->N = bn_from(Bytes(kModulusN, kModulusN + kModulusBytes));
  impl_->g = Bn(BN_new());
  BN_set_word(impl_->g.get(), kGenerator);
}

SrpClient::~SrpClient() = default;

size_t SrpClient::modulus_size() { return kModulusBytes; }

void SrpClient::begin(const std::string& username, const std::string& password,
                      const Bytes& secret_a) {
  username_ = username;
  password_ = password;
  m1_.clear();
  m2_expected_.clear();
  session_key_.clear();

  const Bytes a_bytes = secret_a.empty() ? random_bytes(32) : secret_a;
  impl_->a = bn_from(a_bytes);
  impl_->A = Bn(BN_new());
  BN_mod_exp(impl_->A.get(), impl_->g.get(), impl_->a.get(), impl_->N.get(),
             impl_->ctx.get());
  a_pub_ = bn_to_padded(impl_->A.get());
}

bool SrpClient::set_server(const Bytes& salt, const Bytes& server_b) {
  if (salt.empty() || server_b.empty()) return false;

  Bn B = bn_from(server_b);
  if (!B) return false;

  // B mod N == 0 means an attacker (or a broken server) chose B to force a
  // known session key. RFC 5054 requires aborting.
  Bn b_mod(BN_new());
  BN_mod(b_mod.get(), B.get(), impl_->N.get(), impl_->ctx.get());
  if (BN_is_zero(b_mod.get())) {
    RS_ERROR("server sent B ≡ 0 mod N; aborting pair-setup");
    return false;
  }

  const Bytes n_padded = bn_to_padded(impl_->N.get());
  const Bytes g_padded = bn_to_padded(impl_->g.get());
  const Bytes b_padded = bn_to_padded(B.get());

  // k = H(N | PAD(g))
  Bn k = bn_from(sha512({n_padded, g_padded}));

  // x = H(s | H(I | ":" | P))
  Bytes inner;
  put_str(inner, username_);
  put_u8(inner, ':');
  put_str(inner, password_);
  Bn x = bn_from(sha512({salt, sha512(inner)}));

  // u = H(PAD(A) | PAD(B))
  Bn u = bn_from(sha512({a_pub_, b_padded}));
  if (BN_is_zero(u.get())) {
    RS_ERROR("u == 0; aborting pair-setup");
    return false;
  }

  // S = (B - k * g^x) ^ (a + u * x) mod N
  Bn gx(BN_new());
  BN_mod_exp(gx.get(), impl_->g.get(), x.get(), impl_->N.get(), impl_->ctx.get());

  Bn kgx(BN_new());
  BN_mod_mul(kgx.get(), k.get(), gx.get(), impl_->N.get(), impl_->ctx.get());

  Bn base(BN_new());
  BN_mod_sub(base.get(), B.get(), kgx.get(), impl_->N.get(), impl_->ctx.get());

  Bn ux(BN_new());
  BN_mul(ux.get(), u.get(), x.get(), impl_->ctx.get());
  Bn exp(BN_new());
  BN_add(exp.get(), impl_->a.get(), ux.get());

  Bn S(BN_new());
  BN_mod_exp(S.get(), base.get(), exp.get(), impl_->N.get(), impl_->ctx.get());

  session_key_ = sha512(bn_to_padded(S.get()));

  // M1 = H( H(N) XOR H(g) | H(I) | s | A | B | K )
  //
  // HomeKit hashes the generator in its MINIMAL form here -- a single 0x05
  // byte -- even though k above uses the modulus-width padded form. Padding
  // both is the natural reading of RFC 5054 and is what generic SRP
  // libraries do, so this is easy to get wrong: the exchange runs to
  // completion and the receiver rejects the proof at M4 with a bare
  // "authentication" error that looks exactly like a wrong password.
  const Bytes hn = sha512(n_padded);
  const Bytes hg = sha512(Bytes{kGenerator});
  const Bytes h_xor = xor_bytes(hn, hg);
  Bytes username_bytes(username_.begin(), username_.end());
  const Bytes hi = sha512(username_bytes);

  m1_ = sha512({h_xor, hi, salt, a_pub_, b_padded, session_key_});

  // M2 = H(A | M1 | K)
  m2_expected_ = sha512({a_pub_, m1_, session_key_});
  return true;
}

bool SrpClient::verify_server_proof(const Bytes& m2) const {
  if (m2_expected_.empty()) return false;
  return constant_time_equal(m2, m2_expected_);
}

}  // namespace resonate::crypto
