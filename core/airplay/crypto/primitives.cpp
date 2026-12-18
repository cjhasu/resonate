#define RS_LOG_TAG "crypto"

#include "core/airplay/crypto/primitives.h"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <memory>

#include "core/util/log.h"

namespace resonate::crypto {
namespace {

struct EvpMdCtxDeleter {
  void operator()(EVP_MD_CTX* p) const { EVP_MD_CTX_free(p); }
};
struct EvpPkeyDeleter {
  void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); }
};
struct EvpPkeyCtxDeleter {
  void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); }
};
struct EvpCipherCtxDeleter {
  void operator()(EVP_CIPHER_CTX* p) const { EVP_CIPHER_CTX_free(p); }
};

using MdCtx = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;
using PKey = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using PKeyCtx = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;
using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, EvpCipherCtxDeleter>;

void log_openssl(const char* what) {
  const unsigned long e = ERR_get_error();
  char buf[256] = {0};
  if (e) ERR_error_string_n(e, buf, sizeof(buf));
  RS_ERROR("%s failed: %s", what, e ? buf : "(no detail)");
}

Bytes digest(const EVP_MD* md, const std::vector<Bytes>& parts) {
  MdCtx ctx(EVP_MD_CTX_new());
  if (!ctx) return {};
  if (EVP_DigestInit_ex(ctx.get(), md, nullptr) != 1) return {};
  for (const auto& p : parts) {
    if (!p.empty() && EVP_DigestUpdate(ctx.get(), p.data(), p.size()) != 1) {
      return {};
    }
  }
  Bytes out(static_cast<size_t>(EVP_MD_get_size(md)));
  unsigned int len = 0;
  if (EVP_DigestFinal_ex(ctx.get(), out.data(), &len) != 1) return {};
  out.resize(len);
  return out;
}

}  // namespace

Bytes random_bytes(size_t n) {
  Bytes out(n);
  if (n && RAND_bytes(out.data(), static_cast<int>(n)) != 1) {
    log_openssl("RAND_bytes");
    return {};
  }
  return out;
}

Bytes sha512(const Bytes& data) { return digest(EVP_sha512(), {data}); }
Bytes sha512(const std::vector<Bytes>& parts) {
  return digest(EVP_sha512(), parts);
}
Bytes sha1(const Bytes& data) { return digest(EVP_sha1(), {data}); }

Bytes hkdf_sha512(const Bytes& salt, const Bytes& ikm, const Bytes& info,
                  size_t out_len) {
  EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
  if (!kdf) {
    log_openssl("EVP_KDF_fetch(HKDF)");
    return {};
  }
  EVP_KDF_CTX* ctx = EVP_KDF_CTX_new(kdf);
  EVP_KDF_free(kdf);
  if (!ctx) return {};

  OSSL_PARAM params[5];
  size_t i = 0;
  char digest_name[] = "SHA512";
  params[i++] = OSSL_PARAM_construct_utf8_string("digest", digest_name, 0);
  params[i++] = OSSL_PARAM_construct_octet_string(
      "salt", const_cast<uint8_t*>(salt.data()), salt.size());
  params[i++] = OSSL_PARAM_construct_octet_string(
      "key", const_cast<uint8_t*>(ikm.data()), ikm.size());
  params[i++] = OSSL_PARAM_construct_octet_string(
      "info", const_cast<uint8_t*>(info.data()), info.size());
  params[i] = OSSL_PARAM_construct_end();

  Bytes out(out_len);
  const int rc = EVP_KDF_derive(ctx, out.data(), out_len, params);
  EVP_KDF_CTX_free(ctx);
  if (rc != 1) {
    log_openssl("EVP_KDF_derive");
    return {};
  }
  return out;
}

X25519KeyPair x25519_generate() {
  PKeyCtx ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr));
  if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1) return {};
  EVP_PKEY* raw = nullptr;
  if (EVP_PKEY_keygen(ctx.get(), &raw) != 1) {
    log_openssl("X25519 keygen");
    return {};
  }
  PKey key(raw);

  X25519KeyPair kp;
  size_t len = 32;
  kp.secret.resize(len);
  if (EVP_PKEY_get_raw_private_key(key.get(), kp.secret.data(), &len) != 1) {
    return {};
  }
  kp.secret.resize(len);
  len = 32;
  kp.public_key.resize(len);
  if (EVP_PKEY_get_raw_public_key(key.get(), kp.public_key.data(), &len) != 1) {
    return {};
  }
  kp.public_key.resize(len);
  return kp;
}

std::optional<Bytes> x25519_shared_secret(const Bytes& secret,
                                          const Bytes& peer_public) {
  if (secret.size() != 32 || peer_public.size() != 32) return std::nullopt;

  PKey priv(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr,
                                         secret.data(), secret.size()));
  PKey peer(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr,
                                        peer_public.data(),
                                        peer_public.size()));
  if (!priv || !peer) return std::nullopt;

  PKeyCtx ctx(EVP_PKEY_CTX_new(priv.get(), nullptr));
  if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1) return std::nullopt;
  if (EVP_PKEY_derive_set_peer(ctx.get(), peer.get()) != 1) return std::nullopt;

  size_t len = 0;
  if (EVP_PKEY_derive(ctx.get(), nullptr, &len) != 1) return std::nullopt;
  Bytes out(len);
  if (EVP_PKEY_derive(ctx.get(), out.data(), &len) != 1) return std::nullopt;
  out.resize(len);
  return out;
}

Ed25519KeyPair ed25519_from_seed(const Bytes& seed) {
  Ed25519KeyPair kp;
  if (seed.size() != 32) return kp;
  PKey key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(),
                                        seed.size()));
  if (!key) return kp;
  kp.seed = seed;
  size_t len = 32;
  kp.public_key.resize(len);
  if (EVP_PKEY_get_raw_public_key(key.get(), kp.public_key.data(), &len) != 1) {
    kp.public_key.clear();
    return kp;
  }
  kp.public_key.resize(len);
  return kp;
}

Ed25519KeyPair ed25519_generate() {
  return ed25519_from_seed(random_bytes(32));
}

std::optional<Bytes> ed25519_sign(const Bytes& seed, const Bytes& message) {
  if (seed.size() != 32) return std::nullopt;
  PKey key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(),
                                        seed.size()));
  if (!key) return std::nullopt;

  MdCtx ctx(EVP_MD_CTX_new());
  if (!ctx) return std::nullopt;
  if (EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
    return std::nullopt;
  }
  size_t sig_len = 64;
  Bytes sig(sig_len);
  if (EVP_DigestSign(ctx.get(), sig.data(), &sig_len, message.data(),
                     message.size()) != 1) {
    log_openssl("Ed25519 sign");
    return std::nullopt;
  }
  sig.resize(sig_len);
  return sig;
}

bool ed25519_verify(const Bytes& public_key, const Bytes& message,
                    const Bytes& signature) {
  if (public_key.size() != 32 || signature.size() != 64) return false;
  PKey key(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
                                       public_key.data(), public_key.size()));
  if (!key) return false;

  MdCtx ctx(EVP_MD_CTX_new());
  if (!ctx) return false;
  if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
    return false;
  }
  return EVP_DigestVerify(ctx.get(), signature.data(), signature.size(),
                          message.data(), message.size()) == 1;
}

Bytes build_hap_nonce(const std::string& label) {
  Bytes nonce(12, 0);
  const size_t n = label.size() > 8 ? 8 : label.size();
  // HAP left-pads the 8-byte nonce into a 12-byte field.
  std::memcpy(nonce.data() + 4, label.data(), n);
  return nonce;
}

Bytes build_hap_nonce(uint64_t counter) {
  Bytes nonce(12, 0);
  for (int i = 0; i < 8; ++i) {
    nonce[4 + i] = static_cast<uint8_t>(counter >> (i * 8));  // little-endian
  }
  return nonce;
}

std::optional<Bytes> chacha20_poly1305_encrypt(const Bytes& key,
                                               const Bytes& nonce,
                                               const Bytes& aad,
                                               const Bytes& plaintext) {
  if (key.size() != 32 || nonce.size() != 12) return std::nullopt;
  CipherCtx ctx(EVP_CIPHER_CTX_new());
  if (!ctx) return std::nullopt;
  if (EVP_EncryptInit_ex(ctx.get(), EVP_chacha20_poly1305(), nullptr, nullptr,
                         nullptr) != 1) {
    return std::nullopt;
  }
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN,
                          static_cast<int>(nonce.size()), nullptr) != 1) {
    return std::nullopt;
  }
  if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(),
                         nonce.data()) != 1) {
    return std::nullopt;
  }

  int len = 0;
  if (!aad.empty() &&
      EVP_EncryptUpdate(ctx.get(), nullptr, &len, aad.data(),
                        static_cast<int>(aad.size())) != 1) {
    return std::nullopt;
  }

  Bytes out(plaintext.size() + 16);
  int out_len = 0;
  if (!plaintext.empty() &&
      EVP_EncryptUpdate(ctx.get(), out.data(), &out_len, plaintext.data(),
                        static_cast<int>(plaintext.size())) != 1) {
    return std::nullopt;
  }
  int final_len = 0;
  if (EVP_EncryptFinal_ex(ctx.get(), out.data() + out_len, &final_len) != 1) {
    return std::nullopt;
  }
  const size_t body = static_cast<size_t>(out_len + final_len);
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, 16,
                          out.data() + body) != 1) {
    return std::nullopt;
  }
  out.resize(body + 16);
  return out;
}

std::optional<Bytes> chacha20_poly1305_decrypt(const Bytes& key,
                                               const Bytes& nonce,
                                               const Bytes& aad,
                                               const Bytes& ciphertext) {
  if (key.size() != 32 || nonce.size() != 12 || ciphertext.size() < 16) {
    return std::nullopt;
  }
  const size_t body = ciphertext.size() - 16;

  CipherCtx ctx(EVP_CIPHER_CTX_new());
  if (!ctx) return std::nullopt;
  if (EVP_DecryptInit_ex(ctx.get(), EVP_chacha20_poly1305(), nullptr, nullptr,
                         nullptr) != 1) {
    return std::nullopt;
  }
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN,
                          static_cast<int>(nonce.size()), nullptr) != 1) {
    return std::nullopt;
  }
  if (EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(),
                         nonce.data()) != 1) {
    return std::nullopt;
  }

  int len = 0;
  if (!aad.empty() &&
      EVP_DecryptUpdate(ctx.get(), nullptr, &len, aad.data(),
                        static_cast<int>(aad.size())) != 1) {
    return std::nullopt;
  }

  Bytes out(body);
  int out_len = 0;
  if (body &&
      EVP_DecryptUpdate(ctx.get(), out.data(), &out_len, ciphertext.data(),
                        static_cast<int>(body)) != 1) {
    return std::nullopt;
  }
  Bytes tag(ciphertext.end() - 16, ciphertext.end());
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, 16,
                          tag.data()) != 1) {
    return std::nullopt;
  }
  int final_len = 0;
  if (EVP_DecryptFinal_ex(ctx.get(), out.data() + out_len, &final_len) != 1) {
    return std::nullopt;  // authentication failure
  }
  out.resize(static_cast<size_t>(out_len + final_len));
  return out;
}

std::optional<Bytes> aes128_ctr(const Bytes& key, const Bytes& iv,
                                const Bytes& input) {
  if (key.size() != 16 || iv.size() != 16) return std::nullopt;
  CipherCtx ctx(EVP_CIPHER_CTX_new());
  if (!ctx) return std::nullopt;
  if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_ctr(), nullptr, key.data(),
                         iv.data()) != 1) {
    return std::nullopt;
  }
  Bytes out(input.size());
  int out_len = 0;
  if (!input.empty() &&
      EVP_EncryptUpdate(ctx.get(), out.data(), &out_len, input.data(),
                        static_cast<int>(input.size())) != 1) {
    return std::nullopt;
  }
  int final_len = 0;
  EVP_EncryptFinal_ex(ctx.get(), out.data() + out_len, &final_len);
  out.resize(static_cast<size_t>(out_len + final_len));
  return out;
}

}  // namespace resonate::crypto
