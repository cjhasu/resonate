// A discovered AirPlay receiver, assembled from its mDNS records.
#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "core/airplay/dnssd/dns_message.h"

namespace resonate::airplay {

// Bits in the `features` TXT key. The flag word is published as either one or
// two comma-separated hex values; only the ones the sender acts on are named.
enum FeatureBit : uint64_t {
  kFeatAudio = 1ull << 9,
  kFeatRedundantAudio = 1ull << 11,
  kFeatAudioAes128 = 1ull << 26,
  kFeatUnifiedAdvertising = 1ull << 30,
  kFeatCarPlay = 1ull << 32,
  kFeatAudioMetaCovers = 1ull << 17,
  kFeatAudioMetaProgress = 1ull << 18,
  kFeatAudioMetaText = 1ull << 19,
  kFeatBufferedAudio = 1ull << 40,
  kFeatPtpClock = 1ull << 41,
  kFeatUnifiedPairSetup = 1ull << 46,
  kFeatHomeKitPairing = 1ull << 38,
  kFeatSupportsAirPlay2 = 1ull << 48,
};

// `flags` ("sf"/"flags" TXT key) status bits worth acting on.
enum StatusFlag : uint32_t {
  kStatusPasswordRequired = 1u << 7,
  kStatusPinRequired = 1u << 3,
  kStatusOneTimePairing = 1u << 9,
  kStatusDeviceSetupNeeded = 1u << 10,
};

struct Receiver {
  std::string instance_name;   // "HomePod mini" as advertised
  std::string service_name;    // full "<id>@HomePod._airplay._tcp.local"
  std::string hostname;        // SRV target, e.g. "HomePod-mini.local"
  std::string address;         // resolved A/AAAA, dotted or colon form
  uint16_t port = 7000;
  std::string device_id;       // "deviceid" TXT key, a MAC-shaped string
  std::string model;           // "model", e.g. "AudioAccessory5,1"
  std::string pk;              // "pk", receiver's Ed25519 public key (hex)
  uint64_t features = 0;
  uint32_t status_flags = 0;
  std::map<std::string, std::string> txt;

  bool supports_airplay2() const;
  bool supports_buffered_audio() const;
  bool uses_ptp() const;
  bool requires_password() const;
  bool requires_pin() const;

  // HomePods identify as AudioAccessoryN,N.
  bool is_homepod() const;

  std::string describe() const;
  bool usable() const { return !address.empty() && port != 0; }
};

// Parses the "features" TXT value, which is "0xHI,0xLO" or a single hex word.
uint64_t parse_features(const std::string& value);
uint32_t parse_status_flags(const std::string& value);

// Folds a set of mDNS records into receivers, keyed by service instance.
// Records can arrive across several packets, so the map is updated in place.
void merge_records(const std::vector<dnssd::Record>& records,
                   std::map<std::string, Receiver>& out);

// Collapses the duplicate _airplay/_raop advertisements a single device
// publishes into one entry each, preferring the AirPlay 2 record.
std::vector<Receiver> dedupe_by_public_key(
    const std::map<std::string, Receiver>& receivers);

}  // namespace resonate::airplay
