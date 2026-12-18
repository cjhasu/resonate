#define RS_LOG_TAG "pairing"

#include "core/airplay/crypto/pairing.h"

#include "core/util/log.h"

namespace resonate::crypto {
namespace {

Bytes str_bytes(const std::string& s) { return Bytes(s.begin(), s.end()); }

// HKDF salt/info pairs, verbatim from the HAP specification.
const char kSetupEncryptSalt[] = "Pair-Setup-Encrypt-Salt";
const char kSetupEncryptInfo[] = "Pair-Setup-Encrypt-Info";
const char kSetupControllerSignSalt[] = "Pair-Setup-Controller-Sign-Salt";
const char kSetupControllerSignInfo[] = "Pair-Setup-Controller-Sign-Info";
const char kSetupAccessorySignSalt[] = "Pair-Setup-Accessory-Sign-Salt";
const char kSetupAccessorySignInfo[] = "Pair-Setup-Accessory-Sign-Info";

const char kVerifyEncryptSalt[] = "Pair-Verify-Encrypt-Salt";
const char kVerifyEncryptInfo[] = "Pair-Verify-Encrypt-Info";

const char kControlSalt[] = "Control-Salt";
const char kControlWriteInfo[] = "Control-Write-Encryption-Key";
const char kControlReadInfo[] = "Control-Read-Encryption-Key";
const char kEventsSalt[] = "Events-Salt";
const char kEventsWriteInfo[] = "Events-Write-Encryption-Key";
const char kEventsReadInfo[] = "Events-Read-Encryption-Key";

Bytes hkdf(const char* salt, const Bytes& ikm, const char* info, size_t n = 32) {
  return hkdf_sha512(str_bytes(salt), ikm, str_bytes(info), n);
}

}  // namespace

const char* to_string(PairResult r) {
  switch (r) {
    case PairResult::kNeedMoreData: return "need-more-data";
    case PairResult::kDone:         return "done";
    case PairResult::kFailed:       return "failed";
  }
  return "?";
}

Bytes derive_pair_setup_encryption_key(const Bytes& srp_session_key) {
  return hkdf(kSetupEncryptSalt, srp_session_key, kSetupEncryptInfo);
}

SessionKeys derive_control_keys(const Bytes& shared_secret) {
  SessionKeys keys;
  keys.shared_secret = shared_secret;
  keys.write_key = hkdf(kControlSalt, shared_secret, kControlWriteInfo);
  keys.read_key = hkdf(kControlSalt, shared_secret, kControlReadInfo);
  return keys;
}

// The event channel is a reverse connection, so a client's roles are
// swapped relative to the control channel: we encrypt with Events-Read and
// decrypt what the receiver sends with Events-Write.
SessionKeys derive_event_keys(const Bytes& shared_secret) {
  SessionKeys keys;
  keys.shared_secret = shared_secret;
  keys.write_key = hkdf(kEventsSalt, shared_secret, kEventsReadInfo);
  keys.read_key = hkdf(kEventsSalt, shared_secret, kEventsWriteInfo);
  return keys;
}

Bytes derive_verify_session_key(const Bytes& shared_secret) {
  return hkdf(kVerifyEncryptSalt, shared_secret, kVerifyEncryptInfo);
}

// --- PairingIdentity --------------------------------------------------------

PairingIdentity PairingIdentity::generate(const std::string& device_id) {
  PairingIdentity id;
  id.device_id = device_id;
  auto kp = ed25519_generate();
  id.ltsk = kp.seed;
  id.ltpk = kp.public_key;
  return id;
}

Bytes PairingIdentity::serialize() const {
  Bytes out;
  put_u8(out, 1);  // format version
  auto put_blob = [&out](const Bytes& b) {
    put_be16(out, static_cast<uint16_t>(b.size()));
    put_bytes(out, b);
  };
  put_blob(str_bytes(device_id));
  put_blob(ltsk);
  put_blob(ltpk);
  put_blob(str_bytes(accessory_id));
  put_blob(accessory_ltpk);
  return out;
}

std::optional<PairingIdentity> PairingIdentity::deserialize(const Bytes& blob) {
  Reader r(blob);
  if (r.u8() != 1) return std::nullopt;
  auto take_blob = [&r]() -> Bytes {
    const uint16_t n = r.be16();
    return r.take(n);
  };
  PairingIdentity id;
  const Bytes dev = take_blob();
  id.device_id.assign(dev.begin(), dev.end());
  id.ltsk = take_blob();
  id.ltpk = take_blob();
  const Bytes acc = take_blob();
  id.accessory_id.assign(acc.begin(), acc.end());
  id.accessory_ltpk = take_blob();
  if (!r.ok()) return std::nullopt;
  return id;
}

// --- PairSetup --------------------------------------------------------------

PairSetup::PairSetup(std::string device_id, std::string pin)
    : pin_(std::move(pin)) {
  identity_ = PairingIdentity::generate(std::move(device_id));
}

PairResult PairSetup::fail(const std::string& why) {
  error_ = why;
  RS_ERROR("pair-setup: %s", why.c_str());
  return PairResult::kFailed;
}

Bytes PairSetup::start() {
  expected_state_ = 2;
  tlv8::Builder b;
  b.add(tlv8::Tag::kState, uint8_t{1});
  b.add(tlv8::Tag::kMethod,
        static_cast<uint8_t>(tlv8::Method::kPairSetup));
  if (transient_) {
    // Transient flag, as a single byte. Receivers that follow pair_ap only
    // recognise the one-byte form; a four-byte uint32 here is ignored and
    // the receiver then runs a full non-transient pairing instead.
    b.add(tlv8::Tag::kFlags, uint8_t{0x10});
  }
  return b.build();
}

PairResult PairSetup::handle(const Bytes& response, Bytes* out) {
  auto parsed = tlv8::Parser::parse(response);
  if (!parsed) return fail("malformed TLV8 in reply");

  if (auto err = parsed->error()) {
    std::string detail = std::string("receiver returned error: ") +
                         tlv8::to_string(*err);
    // A backoff carries how long to wait. Retrying before then only
    // extends the lockout, so surface it rather than swallowing it.
    if (auto delay = parsed->get(tlv8::Tag::kRetryDelay)) {
      uint64_t seconds = 0;
      for (size_t i = 0; i < delay->size() && i < 8; ++i) {
        seconds |= static_cast<uint64_t>((*delay)[i]) << (i * 8);
      }
      if (seconds) detail += " (retry in " + std::to_string(seconds) + "s)";
    }
    return fail(detail);
  }

  auto state = parsed->state();
  if (!state) return fail("reply had no state tag");
  if (*state != expected_state_) {
    return fail("unexpected state " + std::to_string(*state) + ", wanted " +
                std::to_string(expected_state_));
  }

  switch (*state) {
    case 2: {  // salt + server public key
      auto salt = parsed->get(tlv8::Tag::kSalt);
      auto server_b = parsed->get(tlv8::Tag::kPublicKey);
      if (!salt || !server_b) return fail("M2 missing salt or public key");

      srp_.begin(SrpClient::kDefaultUsername, pin_);
      if (!srp_.set_server(*salt, *server_b)) {
        return fail("SRP rejected the receiver's public value");
      }

      *out = tlv8::Builder()
                 .add(tlv8::Tag::kState, uint8_t{3})
                 .add(tlv8::Tag::kPublicKey, srp_.public_a())
                 .add(tlv8::Tag::kProof, srp_.proof_m1())
                 .build();
      expected_state_ = 4;
      return PairResult::kNeedMoreData;
    }

    case 4: {  // server proof
      auto proof = parsed->get(tlv8::Tag::kProof);
      if (!proof) return fail("M4 missing proof");
      if (!srp_.verify_server_proof(*proof)) {
        // Wrong PIN, or someone in the middle. Either way, stop.
        return fail("server proof did not verify — wrong PIN?");
      }

      if (transient_) {
        // Transient setup ends at M4: no identity exchange, no pair-verify.
        // The control channel is keyed from the SRP session key directly.
        transient_keys_ = derive_control_keys(srp_.session_key());
        if (!transient_keys_.valid()) {
          return fail("failed to derive transient control keys");
        }
        RS_INFO("transient pair-setup complete");
        return PairResult::kDone;
      }

      // M5: send our identifier, long-term public key and a signature over
      // them, all encrypted under a key derived from the SRP session key.
      const Bytes enc_key = derive_pair_setup_encryption_key(srp_.session_key());
      if (enc_key.size() != 32) return fail("failed to derive M5 key");

      const Bytes sign_key = hkdf(kSetupControllerSignSalt, srp_.session_key(),
                                  kSetupControllerSignInfo);
      Bytes device_info = sign_key;
      put_str(device_info, identity_.device_id);
      put_bytes(device_info, identity_.ltpk);

      auto signature = ed25519_sign(identity_.ltsk, device_info);
      if (!signature) return fail("failed to sign device info");

      const Bytes sub_tlv = tlv8::Builder()
                                .add(tlv8::Tag::kIdentifier, identity_.device_id)
                                .add(tlv8::Tag::kPublicKey, identity_.ltpk)
                                .add(tlv8::Tag::kSignature, *signature)
                                .build();

      auto sealed = chacha20_poly1305_encrypt(
          enc_key, build_hap_nonce(std::string("PS-Msg05")), {}, sub_tlv);
      if (!sealed) return fail("failed to encrypt M5");

      *out = tlv8::Builder()
                 .add(tlv8::Tag::kState, uint8_t{5})
                 .add(tlv8::Tag::kEncryptedData, *sealed)
                 .build();
      expected_state_ = 6;
      return PairResult::kNeedMoreData;
    }

    case 6: {  // accessory identity
      auto sealed = parsed->get(tlv8::Tag::kEncryptedData);
      if (!sealed) return fail("M6 missing encrypted data");

      const Bytes enc_key = derive_pair_setup_encryption_key(srp_.session_key());
      auto plain = chacha20_poly1305_decrypt(
          enc_key, build_hap_nonce(std::string("PS-Msg06")), {}, *sealed);
      if (!plain) return fail("M6 did not authenticate");

      auto sub = tlv8::Parser::parse(*plain);
      if (!sub) return fail("M6 inner TLV8 malformed");

      auto acc_id = sub->get(tlv8::Tag::kIdentifier);
      auto acc_ltpk = sub->get(tlv8::Tag::kPublicKey);
      auto acc_sig = sub->get(tlv8::Tag::kSignature);
      if (!acc_id || !acc_ltpk || !acc_sig) {
        return fail("M6 inner TLV8 incomplete");
      }

      const Bytes acc_sign_key = hkdf(kSetupAccessorySignSalt,
                                      srp_.session_key(),
                                      kSetupAccessorySignInfo);
      Bytes acc_info = acc_sign_key;
      put_bytes(acc_info, *acc_id);
      put_bytes(acc_info, *acc_ltpk);

      if (!ed25519_verify(*acc_ltpk, acc_info, *acc_sig)) {
        return fail("accessory signature did not verify");
      }

      identity_.accessory_id.assign(acc_id->begin(), acc_id->end());
      identity_.accessory_ltpk = *acc_ltpk;
      RS_INFO("pair-setup complete with %s", identity_.accessory_id.c_str());
      return PairResult::kDone;
    }

    default:
      return fail("unhandled state");
  }
}

// --- PairVerify -------------------------------------------------------------

PairVerify::PairVerify(PairingIdentity identity)
    : identity_(std::move(identity)) {}

PairResult PairVerify::fail(const std::string& why) {
  error_ = why;
  RS_ERROR("pair-verify: %s", why.c_str());
  return PairResult::kFailed;
}

Bytes PairVerify::start() {
  ephemeral_ = x25519_generate();
  expected_state_ = 2;
  return tlv8::Builder()
      .add(tlv8::Tag::kState, uint8_t{1})
      .add(tlv8::Tag::kPublicKey, ephemeral_.public_key)
      .build();
}

PairResult PairVerify::handle(const Bytes& response, Bytes* out) {
  auto parsed = tlv8::Parser::parse(response);
  if (!parsed) return fail("malformed TLV8 in reply");

  if (auto err = parsed->error()) {
    return fail(std::string("receiver returned error: ") +
                tlv8::to_string(*err));
  }

  auto state = parsed->state();
  if (!state) return fail("reply had no state tag");
  if (*state != expected_state_) {
    return fail("unexpected state " + std::to_string(*state));
  }

  switch (*state) {
    case 2: {
      auto acc_pub = parsed->get(tlv8::Tag::kPublicKey);
      auto sealed = parsed->get(tlv8::Tag::kEncryptedData);
      if (!acc_pub || !sealed) return fail("M2 incomplete");

      auto shared = x25519_shared_secret(ephemeral_.secret, *acc_pub);
      if (!shared) return fail("X25519 failed");
      accessory_public_ = *acc_pub;
      keys_.shared_secret = *shared;

      const Bytes session_key = derive_verify_session_key(*shared);
      if (session_key.size() != 32) return fail("failed to derive session key");

      auto plain = chacha20_poly1305_decrypt(
          session_key, build_hap_nonce(std::string("PV-Msg02")), {}, *sealed);
      if (!plain) return fail("M2 did not authenticate");

      auto sub = tlv8::Parser::parse(*plain);
      if (!sub) return fail("M2 inner TLV8 malformed");
      auto acc_id = sub->get(tlv8::Tag::kIdentifier);
      auto acc_sig = sub->get(tlv8::Tag::kSignature);
      if (!acc_id || !acc_sig) return fail("M2 inner TLV8 incomplete");

      // The accessory signs its ephemeral key, its id, and ours.
      Bytes acc_info = *acc_pub;
      put_bytes(acc_info, *acc_id);
      put_bytes(acc_info, ephemeral_.public_key);

      const std::string acc_id_str(acc_id->begin(), acc_id->end());
      if (!identity_.accessory_id.empty() &&
          acc_id_str != identity_.accessory_id) {
        return fail("accessory identifier changed since pairing");
      }
      if (!ed25519_verify(identity_.accessory_ltpk, acc_info, *acc_sig)) {
        return fail("accessory signature did not verify");
      }

      // Prove our own identity the same way.
      Bytes device_info = ephemeral_.public_key;
      put_str(device_info, identity_.device_id);
      put_bytes(device_info, *acc_pub);

      auto signature = ed25519_sign(identity_.ltsk, device_info);
      if (!signature) return fail("failed to sign device info");

      const Bytes sub_tlv = tlv8::Builder()
                                .add(tlv8::Tag::kIdentifier, identity_.device_id)
                                .add(tlv8::Tag::kSignature, *signature)
                                .build();

      auto reply = chacha20_poly1305_encrypt(
          session_key, build_hap_nonce(std::string("PV-Msg03")), {}, sub_tlv);
      if (!reply) return fail("failed to encrypt M3");

      *out = tlv8::Builder()
                 .add(tlv8::Tag::kState, uint8_t{3})
                 .add(tlv8::Tag::kEncryptedData, *reply)
                 .build();
      expected_state_ = 4;
      return PairResult::kNeedMoreData;
    }

    case 4: {
      // M4 carries no payload; reaching it means both sides authenticated.
      const Bytes shared = keys_.shared_secret;
      keys_ = derive_control_keys(shared);
      if (!keys_.valid()) return fail("failed to derive transport keys");
      RS_INFO("pair-verify complete");
      return PairResult::kDone;
    }

    default:
      return fail("unhandled state");
  }
}

}  // namespace resonate::crypto
