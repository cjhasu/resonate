#define RS_LOG_TAG "airplay"

#include "core/airplay/receiver.h"

#include <cstdlib>

#include "core/util/log.h"

namespace resonate::airplay {
namespace {

uint64_t parse_hex_u64(const std::string& s) {
  if (s.empty()) return 0;
  return strtoull(s.c_str(), nullptr, 0);  // handles the 0x prefix
}

// "HomePod mini._airplay._tcp.local" -> "HomePod mini"
std::string instance_of(const std::string& service_name) {
  const size_t dot = service_name.find("._");
  return dot == std::string::npos ? service_name : service_name.substr(0, dot);
}

std::string lookup(const std::map<std::string, std::string>& txt,
                   const char* key) {
  auto it = txt.find(key);
  return it == txt.end() ? std::string() : it->second;
}

}  // namespace

uint64_t parse_features(const std::string& value) {
  const size_t comma = value.find(',');
  if (comma == std::string::npos) return parse_hex_u64(value);
  const uint64_t lo = parse_hex_u64(value.substr(0, comma));
  const uint64_t hi = parse_hex_u64(value.substr(comma + 1));
  return hi << 32 | (lo & 0xffffffffull);
}

uint32_t parse_status_flags(const std::string& value) {
  return static_cast<uint32_t>(parse_hex_u64(value));
}

bool Receiver::supports_airplay2() const {
  // Either the explicit bit, or the combination every AirPlay 2 speaker sets.
  return (features & kFeatSupportsAirPlay2) ||
         ((features & kFeatBufferedAudio) && (features & kFeatPtpClock));
}

bool Receiver::supports_buffered_audio() const {
  return (features & kFeatBufferedAudio) != 0;
}

bool Receiver::uses_ptp() const { return (features & kFeatPtpClock) != 0; }

bool Receiver::requires_password() const {
  return (status_flags & kStatusPasswordRequired) != 0;
}

bool Receiver::requires_pin() const {
  return (status_flags & kStatusPinRequired) != 0;
}

bool Receiver::is_homepod() const {
  return model.rfind("AudioAccessory", 0) == 0;
}

std::string Receiver::describe() const {
  std::string out = instance_name;
  if (!model.empty()) out += " (" + model + ")";
  if (!address.empty()) out += " " + address + ":" + std::to_string(port);
  out += supports_airplay2() ? " [airplay2" : " [airplay1";
  if (supports_buffered_audio()) out += ",buffered";
  if (uses_ptp()) out += ",ptp";
  if (requires_password()) out += ",password";
  out += "]";
  return out;
}

void merge_records(const std::vector<dnssd::Record>& records,
                   std::map<std::string, Receiver>& out) {
  // Pass 1: PTR records announce which instances exist.
  for (const auto& r : records) {
    if (r.type != dnssd::RecordType::kPtr) continue;
    if (r.name.find("_airplay._tcp") == std::string::npos &&
        r.name.find("_raop._tcp") == std::string::npos) {
      continue;
    }
    auto& recv = out[r.ptr_target];
    recv.service_name = r.ptr_target;
    if (recv.instance_name.empty()) {
      recv.instance_name = instance_of(r.ptr_target);
    }
  }

  // Pass 2: SRV/TXT fill in the instance; A/AAAA are keyed by hostname and
  // applied afterwards, since they may arrive before the SRV that needs them.
  std::map<std::string, std::string> host_to_addr;
  for (const auto& r : records) {
    switch (r.type) {
      case dnssd::RecordType::kSrv: {
        auto& recv = out[r.name];
        recv.service_name = r.name;
        if (recv.instance_name.empty()) recv.instance_name = instance_of(r.name);
        recv.hostname = r.srv.target;
        recv.port = r.srv.port;
        break;
      }
      case dnssd::RecordType::kTxt: {
        auto& recv = out[r.name];
        recv.service_name = r.name;
        if (recv.instance_name.empty()) recv.instance_name = instance_of(r.name);
        for (const auto& kv : r.txt) recv.txt[kv.first] = kv.second;
        recv.device_id = lookup(recv.txt, "deviceid");
        recv.model = lookup(recv.txt, "model");
        recv.pk = lookup(recv.txt, "pk");
        // _airplay._tcp calls this "features"; _raop._tcp calls the same
        // word "ft". Without the fallback every RAOP record parses as
        // featureless and is misreported as AirPlay 1.
        std::string feat = lookup(recv.txt, "features");
        if (feat.empty()) feat = lookup(recv.txt, "ft");
        if (!feat.empty()) recv.features = parse_features(feat);
        std::string sf = lookup(recv.txt, "flags");
        if (sf.empty()) sf = lookup(recv.txt, "sf");
        if (!sf.empty()) recv.status_flags = parse_status_flags(sf);
        // AirPlay 1 (_raop) instances are named "<macaddr>@<name>".
        const size_t at = recv.instance_name.find('@');
        if (at != std::string::npos) {
          recv.instance_name = recv.instance_name.substr(at + 1);
        }
        break;
      }
      case dnssd::RecordType::kA:
      case dnssd::RecordType::kAaaa: {
        auto formatted = dnssd::format_address(r.address);
        if (formatted.empty()) break;
        // Prefer IPv4: HomePods answer on both and v4 avoids scope-id handling.
        auto it = host_to_addr.find(r.name);
        if (it == host_to_addr.end() || r.type == dnssd::RecordType::kA) {
          host_to_addr[r.name] = formatted;
        }
        break;
      }
      default:
        break;
    }
  }

  for (auto& kv : out) {
    if (kv.second.address.empty() && !kv.second.hostname.empty()) {
      auto it = host_to_addr.find(kv.second.hostname);
      if (it != host_to_addr.end()) kv.second.address = it->second;
    }
  }
}

std::vector<Receiver> dedupe_by_public_key(
    const std::map<std::string, Receiver>& receivers) {
  // A device advertises the same endpoint on both _airplay._tcp and
  // _raop._tcp, so it appears twice. Both records carry the same "pk"
  // (the receiver's Ed25519 identity), which is the reliable join key --
  // the service names differ and the instance names may too.
  std::vector<Receiver> out;
  for (const auto& kv : receivers) {
    const Receiver& r = kv.second;
    if (!r.usable()) continue;

    bool merged = false;
    for (auto& existing : out) {
      const bool same_device =
          (!r.pk.empty() && r.pk == existing.pk) ||
          (r.pk.empty() && existing.address == r.address &&
           existing.port == r.port);
      if (!same_device) continue;

      // Keep whichever entry knows more. The AirPlay 2 record carries the
      // richer TXT, so prefer it, but merge the other's keys in rather
      // than discarding them.
      Receiver& keep = existing;
      const bool replace = r.supports_airplay2() && !keep.supports_airplay2();
      if (replace) {
        Receiver previous = keep;
        keep = r;
        for (const auto& t : previous.txt) keep.txt.emplace(t.first, t.second);
      } else {
        for (const auto& t : r.txt) keep.txt.emplace(t.first, t.second);
        if (keep.features == 0) keep.features = r.features;
        if (keep.model.empty()) keep.model = r.model;
        if (keep.device_id.empty()) keep.device_id = r.device_id;
      }
      merged = true;
      break;
    }
    if (!merged) out.push_back(r);
  }
  return out;
}

}  // namespace resonate::airplay
