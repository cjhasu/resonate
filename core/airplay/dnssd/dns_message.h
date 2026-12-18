// Minimal DNS wire-format codec, scoped to what mDNS service discovery needs:
// query building plus PTR/SRV/TXT/A/AAAA parsing, including name compression.
//
// Android's NsdManager can do discovery too, but it resolves lazily, drops the
// TXT record on some versions, and cannot be driven from a background service
// reliably. Parsing the packets directly is ~300 lines and removes that whole
// class of problem, so the core does it itself and NsdManager stays a fallback.
#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "core/util/bytes.h"

namespace resonate::dnssd {

inline constexpr uint16_t kMdnsPort = 5353;
inline constexpr char kMdnsGroupV4[] = "224.0.0.251";
inline constexpr char kAirplayService[] = "_airplay._tcp.local";
inline constexpr char kRaopService[] = "_raop._tcp.local";

enum class RecordType : uint16_t {
  kA = 1,
  kPtr = 12,
  kTxt = 16,
  kAaaa = 28,
  kSrv = 33,
  kAny = 255,
};

struct SrvData {
  uint16_t priority = 0;
  uint16_t weight = 0;
  uint16_t port = 0;
  std::string target;
};

struct Record {
  std::string name;
  RecordType type = RecordType::kAny;
  uint16_t rr_class = 1;
  uint32_t ttl = 0;

  // Exactly one of these is populated, depending on `type`.
  std::string ptr_target;                       // kPtr
  SrvData srv;                                  // kSrv
  std::map<std::string, std::string> txt;       // kTxt
  std::vector<uint8_t> address;                 // kA (4 bytes) / kAaaa (16)
  Bytes raw;                                    // anything else
};

struct Message {
  uint16_t id = 0;
  uint16_t flags = 0;
  std::vector<std::pair<std::string, RecordType>> questions;
  std::vector<Record> answers;     // answer + authority + additional, merged
  bool is_response() const { return (flags & 0x8000) != 0; }
};

// Builds a multicast query. `unicast_response` sets the QU bit, which gets a
// faster first reply but is ignored by some receivers, so callers normally
// send one QU query then fall back to QM.
Bytes build_query(const std::vector<std::pair<std::string, RecordType>>& questions,
                  bool unicast_response = false, uint16_t id = 0);

// Parses a DNS message. Returns nullopt on malformed input; never throws and
// never reads out of bounds, including for compression-pointer loops.
std::optional<Message> parse(const uint8_t* data, size_t len);
inline std::optional<Message> parse(const Bytes& b) {
  return parse(b.data(), b.size());
}

// Exposed for testing: DNS name encoding/decoding with compression.
void encode_name(Bytes& out, const std::string& name);
std::optional<std::string> decode_name(const uint8_t* data, size_t len,
                                       size_t& pos);

std::string format_address(const std::vector<uint8_t>& addr);

}  // namespace resonate::dnssd
