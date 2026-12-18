// SETUP / RECORD — negotiating the audio stream once pair-verify has
// established the encrypted channel.
//
// AirPlay 2 does this in two SETUP exchanges:
//
//   SETUP #1  session-level: who we are, which timing protocol.
//             Receiver replies with its event and timing ports.
//   SETUP #2  stream-level: codec, frame size, latency, stream keys.
//             Receiver replies with the data and control ports to send to.
//   RECORD    start the clock running.
//
// The builders and parsers here are pure: plist in, plist out. That keeps
// the whole negotiation testable without a receiver, which matters because
// a wrong field here is rejected with a bare 400 and no explanation.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "core/airplay/rtsp/plist.h"
#include "core/util/bytes.h"

namespace resonate::airplay {

// Stream types. 96 is the classic realtime RTP path the RTP sender targets;
// 103 is buffered audio, which uses a different transport entirely.
enum class StreamType : int64_t {
  kRealtimeAudio = 96,
  kBufferedAudio = 103,
  kRemoteControl = 130,
};

// `ct` — how the payload is compressed.
// Values as a working sender sends them (owntone airplay.c): 1 LPCM,
// 2 ALAC, 3 AAC, 4 AAC-ELD, 32 OPUS. These are NOT a bitmask -- sending 4
// for AAC-LC announces AAC-ELD, and the receiver then closes the audio
// connection after reading one frame it cannot decode.
enum class CompressionType : int64_t {
  kPcm = 1,
  kAlac = 2,
  kAac = 3,
  kAacEld = 4,
  kOpus = 32,
};

// Audio format bits, from the same source:
//   18 0x00040000 ALAC/44100/16/2
//   21 0x00200000 ALAC/48000/24/2
//   22 0x00400000 AAC-LC/44100/2
//   23 0x00800000 AAC-LC/48000/2
inline constexpr int kAudioFormatPcm44100 = 11;   // PCM/44100/16/2
inline constexpr int kAudioFormatAlac44100 = 18;
inline constexpr int kAudioFormatAacLc44100 = 22;
inline constexpr int kAudioFormatAacLc48000 = 23;

// Which timing source the session uses. PTP is required for AirPlay 2;
// NTP is the AirPlay 1 fallback.
enum class TimingProtocol { kPtp, kNtp, kNone };

const char* to_string(TimingProtocol p);
const char* to_string(StreamType t);

struct SenderIdentity {
  std::string device_id;     // "AA:BB:CC:DD:EE:FF"-shaped
  std::string session_uuid;  // uppercase UUID
  std::string mac_address;
  std::string name = "Resonate";
  std::string model = "Resonate1,1";
  std::string source_version = "770.8.1";
  std::string os_name = "Android";
  std::string os_version = "16.0";
  std::string os_build_version = "20F66";
};

// ---- SETUP #1: session ----------------------------------------------------

struct SessionSetupRequest {
  SenderIdentity identity;
  TimingProtocol timing = TimingProtocol::kPtp;
  // Some receivers want the peer list even on an NTP session; others reject
  // the request outright if it is present. Which, is not advertised.
  bool include_peer_list = true;
  // Our own addresses, for the receiver's PTP peer list. Required when
  // timing is PTP: the receiver will not start a clock without them.
  std::vector<std::string> local_addresses;
  // Other members of the timing group -- normally the receiver itself.
  // A receiver that does not find itself listed may decline to join.
  std::vector<std::string> peer_addresses;
  uint16_t timing_port = 0;  // only used for NTP
  // Identify as the sender pyatv impersonates. A HomePod answers its NTP
  // session SETUP and ignores ours, and the sender identity is one of the
  // few things that differs; AirPlay is known to gate behaviour on
  // sourceVersion.
  bool pose_as_iphone = false;
};

plist::ValuePtr build_session_setup(const SessionSetupRequest& req);

struct SessionSetupResponse {
  uint16_t event_port = 0;
  uint16_t timing_port = 0;
  std::vector<std::string> timing_peer_addresses;
};

std::optional<SessionSetupResponse> parse_session_setup(
    const plist::ValuePtr& root);

// ---- SETUP #2: stream -----------------------------------------------------

struct StreamSetupRequest {
  StreamType type = StreamType::kRealtimeAudio;
  CompressionType compression = CompressionType::kAlac;

  // The receiver advertises formats as indices; the wire field is the bit,
  // not the index. audio_format_index() does that conversion so callers
  // cannot accidentally send the index.
  int audio_format_bit = -1;

  uint32_t sample_rate = 44100;
  uint8_t channels = 2;
  uint8_t bits_per_sample = 16;
  uint32_t samples_per_frame = 352;
  // A working sender always sends these two; the receiver uses the
  // connection id to tie the audio connection to this stream.
  uint64_t stream_connection_id = 0;
  bool supports_dynamic_stream_id = false;

  uint32_t latency_min = 11025;
  uint32_t latency_max = 88200;

  Bytes shared_key;  // 32 bytes, keys the audio stream cipher
  Bytes shared_iv;   // 16 bytes

  uint16_t control_port = 0;  // our local control port
  bool is_media = true;
};

// Converts a format index from supportedAudioFormatsExtended into the
// bitmask the receiver expects in `audioFormat`. Indices at or above 64
// cannot be expressed this way, which is exactly why the extended list
// exists; those return nullopt.
std::optional<int64_t> audio_format_mask(int index);

plist::ValuePtr build_stream_setup(const StreamSetupRequest& req);

struct StreamSetupResponse {
  uint16_t data_port = 0;
  uint16_t control_port = 0;
  int64_t stream_id = 0;
  StreamType type = StreamType::kRealtimeAudio;
};

std::optional<StreamSetupResponse> parse_stream_setup(
    const plist::ValuePtr& root);

// ---- capability reading ---------------------------------------------------

// Everything the sender needs from GET /info.
struct ReceiverCapabilities {
  std::string name;
  std::string model;
  std::string device_id;
  uint64_t features = 0;
  uint32_t status_flags = 0;
  float initial_volume = 0.0f;
  int64_t volume_control_type = 0;

  // Realtime (RTP) formats, as bit indices.
  std::vector<int> realtime_formats;
  // Buffered formats. Prefer the extended list: the 64-bit mask in
  // supportedFormats truncates every index at or above 64, and receivers
  // really do advertise those.
  std::vector<int> buffered_formats;
  std::vector<int> low_latency_formats;
  bool used_extended_list = false;
};

std::optional<ReceiverCapabilities> parse_info(const plist::ValuePtr& root);

// Expands a 64-bit format mask into bit indices.
std::vector<int> format_bits(int64_t mask);

}  // namespace resonate::airplay
