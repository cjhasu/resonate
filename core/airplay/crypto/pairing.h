// HomeKit pairing, as AirPlay 2 uses it.
//
// Two flows, both carried as TLV8 blobs over RTSP:
//
//   pair-setup   M1..M6  — one-time, needs the PIN shown on the receiver.
//                          Ends with a long-term key pair stored on both
//                          sides, so it never has to run again.
//   pair-verify  M1..M4  — every session. Ephemeral X25519, authenticated
//                          by the long-term keys from pair-setup. Produces
//                          the read/write keys for the encrypted channel.
//
// Both classes are pure state machines: feed them the receiver's TLV8, ask
// for the next TLV8 to send. No sockets, so the whole handshake is testable.
#pragma once

#include <optional>
#include <string>

#include "core/airplay/crypto/primitives.h"
#include "core/airplay/crypto/srp.h"
#include "core/airplay/crypto/tlv8.h"

namespace resonate::crypto {

// Long-term identity. Persist this after a successful pair-setup; losing it
// means the user has to enter the PIN again.
struct PairingIdentity {
  std::string device_id;      // our pairing identifier, a stable UUID-ish string
  Bytes ltsk;                 // 32-byte Ed25519 seed (secret)
  Bytes ltpk;                 // 32-byte Ed25519 public key

  std::string accessory_id;   // receiver's pairing identifier
  Bytes accessory_ltpk;       // receiver's Ed25519 public key

  bool complete() const {
    return !device_id.empty() && ltsk.size() == 32 && ltpk.size() == 32 &&
           !accessory_id.empty() && accessory_ltpk.size() == 32;
  }

  static PairingIdentity generate(const std::string& device_id);

  // Round-trips through a compact binary blob for storage.
  Bytes serialize() const;
  static std::optional<PairingIdentity> deserialize(const Bytes& blob);
};

enum class PairResult {
  kNeedMoreData,  // produced a message; waiting for the receiver's reply
  kDone,
  kFailed,
};

const char* to_string(PairResult r);

// Keys for the encrypted control channel. Produced by pair-verify, or
// directly by a transient pair-setup.
struct SessionKeys {
  Bytes shared_secret;  // X25519 output (pair-verify) or SRP K (transient)
  Bytes write_key;      // controller -> accessory, 32 bytes
  Bytes read_key;       // accessory -> controller, 32 bytes
  bool valid() const {
    return write_key.size() == 32 && read_key.size() == 32;
  }
};

// --------------------------------------------------------------------------
// pair-setup
// --------------------------------------------------------------------------
class PairSetup {
 public:
  PairSetup(std::string device_id, std::string pin);

  // First message to send (state M1).
  Bytes start();

  // Feeds the receiver's TLV8 reply, returns the next message to send in
  // `out` when the result is kNeedMoreData.
  PairResult handle(const Bytes& response, Bytes* out);

  const PairingIdentity& identity() const { return identity_; }
  const std::string& error() const { return error_; }

  // Transient pair-setup: M1-M4 only, no long-term identity, no pair-verify.
  // This is how screenless receivers (HomePod, AirPort Express) authorise a
  // sender. The control channel is keyed straight from the SRP session key.
  void set_transient(bool transient) { transient_ = transient; }
  bool transient() const { return transient_; }
  const Bytes& session_key() const { return srp_.session_key(); }

  // Valid after a transient pair-setup completes.
  const SessionKeys& transient_keys() const { return transient_keys_; }

  // Screenless receivers cannot show a code, so HomeKit specifies a fixed
  // one. Every known sender implementation uses this value.
  static constexpr const char* kTransientPin = "3939";

 private:
  PairResult fail(const std::string& why);

  SrpClient srp_;
  PairingIdentity identity_;
  std::string pin_;
  bool transient_ = false;
  int expected_state_ = 2;
  std::string error_;
  SessionKeys transient_keys_;
};

// --------------------------------------------------------------------------
// pair-verify
// --------------------------------------------------------------------------
class PairVerify {
 public:
  explicit PairVerify(PairingIdentity identity);

  Bytes start();
  PairResult handle(const Bytes& response, Bytes* out);

  const SessionKeys& keys() const { return keys_; }
  const std::string& error() const { return error_; }

 private:
  PairResult fail(const std::string& why);

  PairingIdentity identity_;
  X25519KeyPair ephemeral_;
  Bytes accessory_public_;
  SessionKeys keys_;
  int expected_state_ = 2;
  std::string error_;
};

// Derives the control-channel keys from a shared secret, for both the
// pair-verify and the transient pair-setup paths.
SessionKeys derive_control_keys(const Bytes& shared_secret);

// Keys for the event channel. Client roles are swapped: see the definition.
SessionKeys derive_event_keys(const Bytes& shared_secret);

// Exposed for testing: the HKDF labels HAP specifies.
Bytes derive_pair_setup_encryption_key(const Bytes& srp_session_key);
Bytes derive_verify_session_key(const Bytes& shared_secret);

}  // namespace resonate::crypto
