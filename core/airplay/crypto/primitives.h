// Thin, allocation-safe wrappers over the OpenSSL primitives the AirPlay
// HomeKit pairing flow needs. Everything here is deterministic and testable;
// the only entropy source is random_bytes().
#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "core/util/bytes.h"

namespace resonate::crypto {

Bytes random_bytes(size_t n);

Bytes sha512(const Bytes& data);
Bytes sha512(const std::vector<Bytes>& parts);
Bytes sha1(const Bytes& data);

// HKDF-SHA512, as used for every HAP session key.
Bytes hkdf_sha512(const Bytes& salt, const Bytes& ikm, const Bytes& info,
                  size_t out_len);

// Curve25519 ECDH. Keys are 32 bytes.
struct X25519KeyPair {
  Bytes secret;  // 32
  Bytes public_key;  // 32
};
X25519KeyPair x25519_generate();
std::optional<Bytes> x25519_shared_secret(const Bytes& secret,
                                          const Bytes& peer_public);

// Ed25519 signatures. Secret is the 32-byte seed; signatures are 64 bytes.
struct Ed25519KeyPair {
  Bytes seed;        // 32
  Bytes public_key;  // 32
};
Ed25519KeyPair ed25519_generate();
Ed25519KeyPair ed25519_from_seed(const Bytes& seed);
std::optional<Bytes> ed25519_sign(const Bytes& seed, const Bytes& message);
bool ed25519_verify(const Bytes& public_key, const Bytes& message,
                    const Bytes& signature);

// ChaCha20-Poly1305 with a 96-bit nonce. HAP uses an 8-byte nonce padded with
// four leading zero bytes; build_hap_nonce() does that padding.
Bytes build_hap_nonce(const std::string& label);
Bytes build_hap_nonce(uint64_t counter);

std::optional<Bytes> chacha20_poly1305_encrypt(const Bytes& key,
                                               const Bytes& nonce,
                                               const Bytes& aad,
                                               const Bytes& plaintext);
std::optional<Bytes> chacha20_poly1305_decrypt(const Bytes& key,
                                               const Bytes& nonce,
                                               const Bytes& aad,
                                               const Bytes& ciphertext);

// AES-128-CTR, used for the legacy (AirPlay 1 / RAOP) audio stream cipher.
std::optional<Bytes> aes128_ctr(const Bytes& key, const Bytes& iv,
                                const Bytes& input);

}  // namespace resonate::crypto
