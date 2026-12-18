// SRP-6a client, 3072-bit group, SHA-512 — the flavour HomeKit/AirPlay uses
// for pair-setup. We are always the client; the receiver is the server.
//
// Exchange:
//   -> A, I                 (client public + username "Pair-Setup")
//   <- s, B                 (salt + server public)
//   -> M1                   (client proof, derived from the PIN)
//   <- M2                   (server proof; verifying it authenticates the
//                            receiver, so never skip it)
//
// The shared session key K then keys everything that follows.
#pragma once

#include <memory>
#include <optional>
#include <string>

#include "core/util/bytes.h"

namespace resonate::crypto {

class SrpClient {
 public:
  SrpClient();
  ~SrpClient();

  SrpClient(const SrpClient&) = delete;
  SrpClient& operator=(const SrpClient&) = delete;

  // Default username for AirPlay/HomeKit pair-setup.
  static constexpr const char* kDefaultUsername = "Pair-Setup";

  // Starts an exchange. `secret_a` is exposed only so tests can pin it;
  // production callers leave it empty and get 32 random bytes.
  void begin(const std::string& username, const std::string& password,
             const Bytes& secret_a = {});

  // Client public value A, 384 bytes.
  const Bytes& public_a() const { return a_pub_; }

  // Consumes the server's salt and public value B. Returns false if B is
  // invalid (zero mod N), which means the exchange must be abandoned.
  bool set_server(const Bytes& salt, const Bytes& server_b);

  // Client proof M1. Empty until set_server() has succeeded.
  const Bytes& proof_m1() const { return m1_; }

  // Shared session key K = H(S), 64 bytes.
  const Bytes& session_key() const { return session_key_; }

  // Checks the server's M2. A mismatch means the receiver did not know the
  // PIN — treat it as a failed pairing, not a retryable error.
  bool verify_server_proof(const Bytes& m2) const;

  // The group modulus length in bytes (384). Values are left-padded to this.
  static size_t modulus_size();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;

  std::string username_;
  std::string password_;
  Bytes a_pub_;
  Bytes m1_;
  Bytes m2_expected_;
  Bytes session_key_;
};

}  // namespace resonate::crypto
