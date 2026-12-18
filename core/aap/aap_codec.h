// AAP / AACP — Apple Accessory (Communication) Protocol.
//
// AirPods expose a proprietary control channel on a classic-Bluetooth L2CAP
// PSM alongside the standard A2DP/AVRCP profiles. Every frame on that channel
// starts with the same four-byte prefix, followed by a little-endian opcode
// and an opcode-specific body.
//
//   04 00 04 00 | <opcode:le16> | <body...>
//
// Everything in this file is derived from public reverse-engineering work
// (tyalie's AAP protocol notes, the LibrePods project). None of it is
// documented by Apple, so opcodes are grouped by how well attested they are:
// kVerified entries are reproduced consistently across devices and write-ups;
// anything else is passed through as a raw frame rather than guessed at.
//
// The codec is pure: no sockets, no threads, no platform types. Feed it bytes
// from an L2CAP socket, get events out; ask it for bytes, write them back.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "core/util/bytes.h"

namespace resonate::aap {

inline constexpr uint16_t kL2capPsm = 0x1001;  // 4097
inline constexpr uint16_t kAttPsm = 0x001f;    // 31, bare ATT for a few settings

// Four bytes that open every AAP frame.
inline constexpr uint8_t kPrefix[4] = {0x04, 0x00, 0x04, 0x00};

enum class Opcode : uint16_t {
  kHandshake = 0x0000,
  kBattery = 0x0004,
  kEarDetection = 0x0006,
  kControlCommand = 0x0009,  // set/report a named setting
  kNotificationFilter = 0x000f,
  kMetadata = 0x001d,
  kFeatureFlags = 0x004d,
  kStemPress = 0x0017,
  kUnknown = 0xffff,
};

// Identifiers carried inside a kControlCommand frame. The AirPods answer with
// the same identifier, so one table serves both directions.
enum class Setting : uint8_t {
  kNoiseControl = 0x0d,
  kConversationalAwareness = 0x28,
  kEarDetectionEnabled = 0x1c,
  kSingleEarAnc = 0x1b,
  kVolumeSwipe = 0x25,
  kAdaptiveVolume = 0x26,
  kPressSpeed = 0x17,
  kPressHoldDuration = 0x18,
  kToneVolume = 0x1f,
};

// Listening modes, as carried by kNoiseControl.
enum class NoiseControl : uint8_t {
  kOff = 0x01,
  kNoiseCancellation = 0x02,
  kTransparency = 0x03,
  kAdaptive = 0x04,
};

const char* to_string(NoiseControl mode);
std::optional<NoiseControl> noise_control_from_string(const std::string& s);

// Which bud (or the case) a battery or ear-detection report refers to.
enum class Component : uint8_t {
  kSingle = 0x01,
  kRight = 0x02,
  kLeft = 0x04,
  kCase = 0x08,
  kUnknownComponent = 0x00,
};

enum class ChargeState : uint8_t {
  kCharging = 0x01,
  kDischarging = 0x02,
  kDisconnected = 0x04,
  kUnknownCharge = 0x00,
};

struct BatteryEntry {
  Component component = Component::kUnknownComponent;
  uint8_t level_percent = 0;  // 0..100; 0xff in the wire format means unknown
  ChargeState state = ChargeState::kUnknownCharge;
  bool known = false;  // false when the bud did not report a level
};

enum class EarStatus : uint8_t {
  kInEar = 0x00,
  kOutOfEar = 0x01,
  kInCase = 0x02,
};

// ---------------------------------------------------------------------------
// Events decoded from the AirPods.
// ---------------------------------------------------------------------------
enum class EventKind {
  kNone,
  kBattery,
  kEarDetection,
  kNoiseControlChanged,
  kSettingChanged,
  kMetadata,
  kHandshakeAck,
  kRaw,  // well-formed frame we deliberately do not interpret
};

struct DeviceMetadata {
  std::string model;
  std::string name;
  std::string firmware;
};

struct Event {
  EventKind kind = EventKind::kNone;

  // kBattery
  std::vector<BatteryEntry> battery;

  // kEarDetection
  EarStatus primary = EarStatus::kInCase;
  EarStatus secondary = EarStatus::kInCase;

  // kNoiseControlChanged
  NoiseControl noise_control = NoiseControl::kOff;

  // kSettingChanged / kRaw
  uint8_t setting_id = 0;
  Bytes payload;
  Opcode opcode = Opcode::kUnknown;
};

// ---------------------------------------------------------------------------
// Encoding — frames to send to the AirPods.
// ---------------------------------------------------------------------------

// Sent first, before anything else will be answered.
Bytes encode_handshake();

// Asks the buds to push battery/ear/setting notifications unprompted.
Bytes encode_notification_filter();

// Unlocks the feature set that the buds otherwise reserve for Apple hosts.
// Only takes effect if the host's Device ID profile also claims Apple's
// vendor ID (0x004c) — see platform/android for how that is arranged.
Bytes encode_feature_flags();

// Generic setter: 04 00 04 00 | 09 00 | id | v0 v1 v2 v3
Bytes encode_setting(Setting id, uint8_t value);
Bytes encode_setting_raw(uint8_t id, uint8_t v0, uint8_t v1 = 0, uint8_t v2 = 0,
                         uint8_t v3 = 0);

Bytes encode_noise_control(NoiseControl mode);
Bytes encode_conversational_awareness(bool enabled);
Bytes encode_ear_detection(bool enabled);

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

// True when `frame` starts with the AAP prefix and holds a complete opcode.
bool is_aap_frame(const uint8_t* data, size_t len);

// Decodes one complete frame. Returns nullopt when the frame is malformed or
// truncated; the caller is responsible for framing (L2CAP preserves message
// boundaries, so one recv() is normally one frame).
std::optional<Event> decode(const uint8_t* data, size_t len);
inline std::optional<Event> decode(const Bytes& b) {
  return decode(b.data(), b.size());
}

const char* to_string(EventKind kind);
std::string describe(const Event& ev);

}  // namespace resonate::aap
