#define RS_LOG_TAG "aap"

#include "core/aap/aap_codec.h"

#include <algorithm>
#include <cstring>

#include "core/util/log.h"

namespace resonate::aap {
namespace {

// Body of the opening handshake. Constant across every model observed.
constexpr uint8_t kHandshakeBody[] = {0x01, 0x00, 0x02, 0x00, 0x00, 0x00,
                                      0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

// Bitmask asking for every notification class the buds know how to push.
constexpr uint8_t kNotificationFilterBody[] = {0xff, 0xff, 0xfe, 0xff};

// "Treat me as an Apple host" feature request.
constexpr uint8_t kFeatureFlagsBody[] = {0xff, 0x00, 0x00, 0x00,
                                         0x00, 0x00, 0x00, 0x00, 0x00};

Bytes frame(Opcode op, const uint8_t* body, size_t body_len) {
  Bytes out;
  out.reserve(6 + body_len);
  put_bytes(out, kPrefix, sizeof(kPrefix));
  put_le16(out, static_cast<uint16_t>(op));
  if (body_len) put_bytes(out, body, body_len);
  return out;
}

Component component_from_wire(uint8_t v) {
  switch (v) {
    case 0x01: return Component::kSingle;
    case 0x02: return Component::kRight;
    case 0x04: return Component::kLeft;
    case 0x08: return Component::kCase;
    default:   return Component::kUnknownComponent;
  }
}

ChargeState charge_from_wire(uint8_t v) {
  switch (v) {
    case 0x01: return ChargeState::kCharging;
    case 0x02: return ChargeState::kDischarging;
    case 0x04: return ChargeState::kDisconnected;
    default:   return ChargeState::kUnknownCharge;
  }
}

}  // namespace

const char* to_string(NoiseControl mode) {
  switch (mode) {
    case NoiseControl::kOff:               return "off";
    case NoiseControl::kNoiseCancellation: return "anc";
    case NoiseControl::kTransparency:      return "transparency";
    case NoiseControl::kAdaptive:          return "adaptive";
  }
  return "?";
}

std::optional<NoiseControl> noise_control_from_string(const std::string& s) {
  std::string k;
  k.reserve(s.size());
  for (char c : s) k.push_back(static_cast<char>(::tolower(c)));
  if (k == "off")                               return NoiseControl::kOff;
  if (k == "anc" || k == "noise_cancellation")  return NoiseControl::kNoiseCancellation;
  if (k == "transparency")                      return NoiseControl::kTransparency;
  if (k == "adaptive")                          return NoiseControl::kAdaptive;
  return std::nullopt;
}

// --- encoding ---------------------------------------------------------------

Bytes encode_handshake() {
  return frame(Opcode::kHandshake, kHandshakeBody, sizeof(kHandshakeBody));
}

Bytes encode_notification_filter() {
  return frame(Opcode::kNotificationFilter, kNotificationFilterBody,
               sizeof(kNotificationFilterBody));
}

Bytes encode_feature_flags() {
  return frame(Opcode::kFeatureFlags, kFeatureFlagsBody,
               sizeof(kFeatureFlagsBody));
}

Bytes encode_setting_raw(uint8_t id, uint8_t v0, uint8_t v1, uint8_t v2,
                         uint8_t v3) {
  const uint8_t body[] = {id, v0, v1, v2, v3};
  return frame(Opcode::kControlCommand, body, sizeof(body));
}

Bytes encode_setting(Setting id, uint8_t value) {
  return encode_setting_raw(static_cast<uint8_t>(id), value);
}

Bytes encode_noise_control(NoiseControl mode) {
  return encode_setting(Setting::kNoiseControl, static_cast<uint8_t>(mode));
}

Bytes encode_conversational_awareness(bool enabled) {
  // 0x01 enables, 0x02 disables — not the usual 1/0 convention.
  return encode_setting(Setting::kConversationalAwareness,
                        enabled ? 0x01 : 0x02);
}

Bytes encode_ear_detection(bool enabled) {
  return encode_setting(Setting::kEarDetectionEnabled, enabled ? 0x01 : 0x02);
}

// --- decoding ---------------------------------------------------------------

bool is_aap_frame(const uint8_t* data, size_t len) {
  return len >= 6 && std::memcmp(data, kPrefix, sizeof(kPrefix)) == 0;
}

std::optional<Event> decode(const uint8_t* data, size_t len) {
  if (!is_aap_frame(data, len)) return std::nullopt;

  Reader r(data, len);
  r.skip(4);
  const auto opcode = static_cast<Opcode>(r.le16());

  Event ev;
  ev.opcode = opcode;

  switch (opcode) {
    case Opcode::kBattery: {
      const uint8_t count = r.u8();
      // Each entry is five bytes: component, 0x01, level, state, 0x01.
      for (uint8_t i = 0; i < count && r.remaining() >= 5; ++i) {
        BatteryEntry e;
        e.component = component_from_wire(r.u8());
        r.skip(1);
        const uint8_t level = r.u8();
        e.state = charge_from_wire(r.u8());
        r.skip(1);
        e.known = level <= 100;
        e.level_percent = e.known ? level : 0;
        ev.battery.push_back(e);
      }
      if (!r.ok() || ev.battery.empty()) return std::nullopt;
      ev.kind = EventKind::kBattery;
      return ev;
    }

    case Opcode::kEarDetection: {
      if (r.remaining() < 2) return std::nullopt;
      ev.primary = static_cast<EarStatus>(r.u8());
      ev.secondary = static_cast<EarStatus>(r.u8());
      if (!r.ok()) return std::nullopt;
      ev.kind = EventKind::kEarDetection;
      return ev;
    }

    case Opcode::kControlCommand: {
      if (r.remaining() < 2) return std::nullopt;
      ev.setting_id = r.u8();
      ev.payload = r.take(r.remaining());
      if (!r.ok() || ev.payload.empty()) return std::nullopt;

      if (ev.setting_id == static_cast<uint8_t>(Setting::kNoiseControl)) {
        const uint8_t v = ev.payload[0];
        if (v >= 0x01 && v <= 0x04) {
          ev.noise_control = static_cast<NoiseControl>(v);
          ev.kind = EventKind::kNoiseControlChanged;
          return ev;
        }
      }
      ev.kind = EventKind::kSettingChanged;
      return ev;
    }

    case Opcode::kMetadata: {
      ev.kind = EventKind::kMetadata;
      ev.payload = r.take(r.remaining());
      return ev;
    }

    case Opcode::kHandshake: {
      ev.kind = EventKind::kHandshakeAck;
      ev.payload = r.take(r.remaining());
      return ev;
    }

    default: {
      ev.kind = EventKind::kRaw;
      ev.payload = r.take(r.remaining());
      RS_TRACE("unhandled opcode 0x%04x len=%zu",
               static_cast<unsigned>(opcode), ev.payload.size());
      return ev;
    }
  }
}

const char* to_string(EventKind kind) {
  switch (kind) {
    case EventKind::kNone:                return "none";
    case EventKind::kBattery:             return "battery";
    case EventKind::kEarDetection:        return "ear";
    case EventKind::kNoiseControlChanged: return "noise-control";
    case EventKind::kSettingChanged:      return "setting";
    case EventKind::kMetadata:            return "metadata";
    case EventKind::kHandshakeAck:        return "handshake-ack";
    case EventKind::kRaw:                 return "raw";
  }
  return "?";
}

std::string describe(const Event& ev) {
  std::string out = to_string(ev.kind);
  switch (ev.kind) {
    case EventKind::kBattery:
      for (const auto& b : ev.battery) {
        out += " [";
        switch (b.component) {
          case Component::kLeft:   out += "L"; break;
          case Component::kRight:  out += "R"; break;
          case Component::kCase:   out += "case"; break;
          case Component::kSingle: out += "single"; break;
          default:                 out += "?"; break;
        }
        out += "=";
        out += b.known ? std::to_string(b.level_percent) + "%" : "?";
        if (b.state == ChargeState::kCharging) out += " chg";
        out += "]";
      }
      break;
    case EventKind::kNoiseControlChanged:
      out += " ";
      out += to_string(ev.noise_control);
      break;
    case EventKind::kEarDetection:
      out += " primary=" + std::to_string(static_cast<int>(ev.primary)) +
             " secondary=" + std::to_string(static_cast<int>(ev.secondary));
      break;
    case EventKind::kSettingChanged:
    case EventKind::kRaw:
      out += " id=0x" + hex(&ev.setting_id, 1, false) + " " + hex(ev.payload);
      break;
    default:
      break;
  }
  return out;
}

}  // namespace resonate::aap
