#define RS_LOG_TAG "setup"

#include "core/airplay/stream_setup.h"

#include "core/util/log.h"

namespace resonate::airplay {
namespace {

using plist::Value;

int64_t as_int(const plist::ValuePtr& d, const char* key, int64_t fallback = 0) {
  if (!d) return fallback;
  auto v = d->get(key);
  if (!v) return fallback;
  if (v->type() == plist::Type::kInt) return v->as_int();
  if (v->type() == plist::Type::kReal) return static_cast<int64_t>(v->as_real());
  return fallback;
}

std::string as_string(const plist::ValuePtr& d, const char* key) {
  if (!d) return {};
  auto v = d->get(key);
  return (v && v->type() == plist::Type::kString) ? v->as_string() : std::string();
}

double as_real(const plist::ValuePtr& d, const char* key, double fallback = 0) {
  if (!d) return fallback;
  auto v = d->get(key);
  if (!v) return fallback;
  if (v->type() == plist::Type::kReal) return v->as_real();
  if (v->type() == plist::Type::kInt) return static_cast<double>(v->as_int());
  return fallback;
}

}  // namespace

const char* to_string(TimingProtocol p) {
  switch (p) {
    case TimingProtocol::kPtp:  return "PTP";
    case TimingProtocol::kNtp:  return "NTP";
    case TimingProtocol::kNone: return "None";
  }
  return "None";
}

const char* to_string(StreamType t) {
  switch (t) {
    case StreamType::kRealtimeAudio: return "realtime-audio";
    case StreamType::kBufferedAudio: return "buffered-audio";
    case StreamType::kRemoteControl: return "remote-control";
  }
  return "?";
}

std::vector<int> format_bits(int64_t mask) {
  std::vector<int> out;
  const auto u = static_cast<uint64_t>(mask);
  for (int b = 0; b < 64; ++b) {
    if (u >> b & 1ull) out.push_back(b);
  }
  return out;
}

std::optional<int64_t> audio_format_mask(int index) {
  if (index < 0 || index > 63) return std::nullopt;
  return static_cast<int64_t>(1ull << index);
}

// ---- SETUP #1 --------------------------------------------------------------

plist::ValuePtr build_session_setup(const SessionSetupRequest& req) {
  auto root = Value::dict();
  root->set("deviceID", req.identity.device_id.c_str());
  root->set("sessionUUID", req.identity.session_uuid.c_str());

  root->set("macAddress", req.identity.mac_address.c_str());
  root->set("name", req.identity.name.c_str());
  root->set("model", req.identity.model.c_str());
  root->set("sourceVersion", req.identity.source_version.c_str());
  root->set("osName", req.identity.os_name.c_str());
  root->set("osVersion", req.identity.os_version.c_str());
  root->set("osBuildVersion", req.identity.os_build_version.c_str());
  root->set("statsCollectionEnabled", false);

  root->set("timingProtocol", to_string(req.timing));

  if (req.timing == TimingProtocol::kNtp && req.timing_port) {
    root->set("timingPort", static_cast<int64_t>(req.timing_port));
  }

  if (req.timing == TimingProtocol::kPtp || req.include_peer_list) {
    // The receiver will not start its clock without somewhere to send PTP,
    // so an empty address list fails here rather than later at RECORD.
    auto peer = Value::dict();
    auto addresses = Value::array();
    for (const auto& a : req.local_addresses) {
      addresses->push(Value::string(a));
    }
    peer->set("Addresses", addresses);
    peer->set("ID", req.identity.device_id.c_str());
    root->set("timingPeerInfo", peer);

    // The peer list describes the whole timing group, not just us.
    auto peers = Value::array();
    peers->push(peer);
    for (const auto& addr : req.peer_addresses) {
      auto other = Value::dict();
      auto other_addrs = Value::array();
      other_addrs->push(Value::string(addr));
      other->set("Addresses", other_addrs);
      other->set("ID", addr.c_str());
      peers->push(other);
    }
    root->set("timingPeerList", peers);
  }

  // Single-sender session; we are not joining or leading a speaker group.
  root->set("isMultiSelectAirPlay", true);
  root->set("groupContainsGroupLeader", false);
  root->set("senderSupportsRelay", false);
  return root;
}

std::optional<SessionSetupResponse> parse_session_setup(
    const plist::ValuePtr& root) {
  if (!root || root->type() != plist::Type::kDict) return std::nullopt;

  SessionSetupResponse out;
  out.event_port = static_cast<uint16_t>(as_int(root, "eventPort"));
  out.timing_port = static_cast<uint16_t>(as_int(root, "timingPort"));

  if (auto peer = root->get("timingPeerInfo")) {
    if (auto addrs = peer->get("Addresses")) {
      if (addrs->type() == plist::Type::kArray) {
        for (const auto& a : addrs->as_array()) {
          if (a->type() == plist::Type::kString) {
            out.timing_peer_addresses.push_back(a->as_string());
          }
        }
      }
    }
  }

  // An event port of zero means the receiver did not accept the session.
  if (out.event_port == 0) {
    RS_WARN("session SETUP returned no eventPort");
    return std::nullopt;
  }
  return out;
}

// ---- SETUP #2 --------------------------------------------------------------

plist::ValuePtr build_stream_setup(const StreamSetupRequest& req) {
  auto stream = Value::dict();
  stream->set("type", static_cast<int64_t>(req.type));
  stream->set("ct", static_cast<int64_t>(req.compression));

  if (auto mask = audio_format_mask(req.audio_format_bit)) {
    stream->set("audioFormat", *mask);
  }
  // No audioFormatIndex / ch / ss: owntone's working sender emits neither,
  // and a receiver that reads audioFormatIndex alongside audioFormat has two
  // sources of truth for the codec.
  stream->set("sr", static_cast<int64_t>(req.sample_rate));
  stream->set("spf", static_cast<int64_t>(req.samples_per_frame));

  stream->set("latencyMin", static_cast<int64_t>(req.latency_min));
  stream->set("latencyMax", static_cast<int64_t>(req.latency_max));

  if (!req.shared_key.empty()) stream->set("shk", req.shared_key);
  if (!req.shared_iv.empty()) stream->set("shiv", req.shared_iv);

  if (req.control_port) {
    stream->set("controlPort", static_cast<int64_t>(req.control_port));
  }
  stream->set("isMedia", req.is_media);
  stream->set("audioMode", "default");
  stream->set("supportsDynamicStreamID", req.supports_dynamic_stream_id);
  if (req.stream_connection_id) {
    stream->set("streamConnectionID",
                static_cast<int64_t>(req.stream_connection_id));
  }

  auto streams = Value::array();
  streams->push(stream);

  auto root = Value::dict();
  root->set("streams", streams);
  return root;
}

std::optional<StreamSetupResponse> parse_stream_setup(
    const plist::ValuePtr& root) {
  if (!root || root->type() != plist::Type::kDict) return std::nullopt;

  auto streams = root->get("streams");
  if (!streams || streams->type() != plist::Type::kArray ||
      streams->as_array().empty()) {
    RS_WARN("stream SETUP reply had no streams array");
    return std::nullopt;
  }

  const auto& s = streams->as_array()[0];
  StreamSetupResponse out;
  out.data_port = static_cast<uint16_t>(as_int(s, "dataPort"));
  out.control_port = static_cast<uint16_t>(as_int(s, "controlPort"));
  out.stream_id = as_int(s, "streamID");
  out.type = static_cast<StreamType>(as_int(s, "type",
                                            static_cast<int64_t>(out.type)));

  if (out.data_port == 0) {
    RS_WARN("stream SETUP returned no dataPort");
    return std::nullopt;
  }
  return out;
}

// ---- GET /info -------------------------------------------------------------

std::optional<ReceiverCapabilities> parse_info(const plist::ValuePtr& root) {
  if (!root || root->type() != plist::Type::kDict) return std::nullopt;

  ReceiverCapabilities caps;
  caps.name = as_string(root, "name");
  caps.model = as_string(root, "model");
  caps.device_id = as_string(root, "deviceID");
  caps.features = static_cast<uint64_t>(as_int(root, "features"));
  caps.status_flags = static_cast<uint32_t>(as_int(root, "statusFlags"));
  caps.initial_volume = static_cast<float>(as_real(root, "initialVolume"));
  caps.volume_control_type = as_int(root, "volumeControlType");

  if (auto formats = root->get("supportedFormats")) {
    caps.realtime_formats = format_bits(as_int(formats, "audioStream"));
    caps.buffered_formats = format_bits(as_int(formats, "bufferStream"));
    caps.low_latency_formats =
        format_bits(as_int(formats, "lowLatencyAudioStream"));
  }

  // supportedAudioFormatsExtended supersedes the mask: indices at or above
  // 64 cannot appear in a 64-bit word, and receivers do advertise them.
  if (auto ext = root->get("supportedAudioFormatsExtended")) {
    if (auto buffered = ext->get("bufferStream")) {
      if (buffered->type() == plist::Type::kArray) {
        std::vector<int> list;
        for (const auto& v : buffered->as_array()) {
          if (v->type() == plist::Type::kInt) {
            list.push_back(static_cast<int>(v->as_int()));
          }
        }
        if (!list.empty()) {
          caps.buffered_formats = list;
          caps.used_extended_list = true;
        }
      }
    }
  }

  return caps;
}

}  // namespace resonate::airplay
