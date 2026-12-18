// HAP TLV8: the type-length-value encoding every pairing message is carried in.
//
// The only real subtlety is fragmentation — a value longer than 255 bytes is
// split into consecutive items of the same type, which the reader must
// concatenate. Public keys and certificates routinely exceed 255 bytes, so
// getting this wrong fails at exactly the point it is hardest to debug.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "core/util/bytes.h"

namespace resonate::tlv8 {

enum class Tag : uint8_t {
  kMethod = 0x00,
  kIdentifier = 0x01,
  kSalt = 0x02,
  kPublicKey = 0x03,
  kProof = 0x04,
  kEncryptedData = 0x05,
  kState = 0x06,
  kError = 0x07,
  kRetryDelay = 0x08,
  kCertificate = 0x09,
  kSignature = 0x0a,
  kPermissions = 0x0b,
  kFragmentData = 0x0c,
  kFragmentLast = 0x0d,
  kFlags = 0x13,
  kSeparator = 0xff,
};

enum class Method : uint8_t {
  kPairSetup = 0x00,
  kPairSetupWithAuth = 0x01,
  kPairVerify = 0x02,
  kAddPairing = 0x03,
  kRemovePairing = 0x04,
  kListPairings = 0x05,
};

enum class Error : uint8_t {
  kUnknown = 0x01,
  kAuthentication = 0x02,
  kBackoff = 0x03,
  kMaxPeers = 0x04,
  kMaxTries = 0x05,
  kUnavailable = 0x06,
  kBusy = 0x07,
};

const char* to_string(Error e);

// Ordered list of items; order matters on the wire for separators.
class Builder {
 public:
  Builder& add(Tag tag, const Bytes& value);
  Builder& add(Tag tag, uint8_t value);
  Builder& add(Tag tag, const std::string& value);
  Builder& add_separator();
  Bytes build() const;

 private:
  std::vector<std::pair<Tag, Bytes>> items_;
};

class Parser {
 public:
  // Returns nullopt only on a truncated item; unknown tags are kept.
  static std::optional<Parser> parse(const uint8_t* data, size_t len);
  static std::optional<Parser> parse(const Bytes& b) {
    return parse(b.data(), b.size());
  }

  std::optional<Bytes> get(Tag tag) const;
  std::optional<uint8_t> get_u8(Tag tag) const;
  std::string get_string(Tag tag) const;
  bool has(Tag tag) const;
  std::optional<Error> error() const;
  std::optional<uint8_t> state() const;

  const std::vector<std::pair<Tag, Bytes>>& items() const { return items_; }

 private:
  std::vector<std::pair<Tag, Bytes>> items_;
};

}  // namespace resonate::tlv8
