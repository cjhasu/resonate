// The facade the platform layer talks to: one object that owns discovery,
// pairing, the RTSP session and the audio pipeline.
//
// Everything below this line is reachable from a single JNI handle, which
// keeps the Android side to one long-lived pointer rather than a web of them.
#pragma once

#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "core/airplay/crypto/pairing.h"
#include "core/airplay/dnssd/mdns_browser.h"
#include "core/airplay/receiver.h"
#include "core/airplay/rtp/audio_streamer.h"
#include "core/airplay/rtp/ptp_clock.h"
#include "core/airplay/rtp/rtp_sender.h"
#include "core/airplay/rtsp/rtsp_client.h"
#include "core/audio/alac_encoder.h"
#include "core/audio/equalizer.h"
#include "core/audio/ring_buffer.h"

namespace resonate::airplay {

enum class SessionState {
  kIdle,
  kDiscovering,
  kConnecting,
  kPairingRequired,  // the receiver wants a PIN
  kReady,
  kStreaming,
  kError,
};

const char* to_string(SessionState s);

// Persisted pairings, keyed by receiver device id. The platform layer backs
// this with whatever secure storage it has (EncryptedSharedPreferences on
// Android); core/ never touches the filesystem.
class PairingStore {
 public:
  virtual ~PairingStore() = default;
  virtual std::optional<Bytes> load(const std::string& device_id) = 0;
  virtual void save(const std::string& device_id, const Bytes& blob) = 0;
  virtual void erase(const std::string& device_id) = 0;
};

class Session {
 public:
  using StateCallback = std::function<void(SessionState, const std::string&)>;
  using DiscoveryCallback = std::function<void(const Receiver&)>;

  explicit Session(std::string device_id);
  ~Session();

  Session(const Session&) = delete;
  Session& operator=(const Session&) = delete;

  void set_pairing_store(std::shared_ptr<PairingStore> store);
  void set_state_callback(StateCallback cb);
  void set_discovery_callback(DiscoveryCallback cb);

  // Discovery.
  bool start_discovery();
  void stop_discovery();
  std::vector<Receiver> receivers() const;

  // Connects and authenticates. Returns kPairingRequired when the receiver
  // has no stored pairing — call pair_with_pin() with what it displays.
  SessionState connect(const Receiver& receiver);
  SessionState pair_with_pin(const std::string& pin);
  void disconnect();

  // Audio. Push interleaved signed 16-bit frames; the sender paces them.
  // start_stream() performs the whole negotiation the receiver requires --
  // see the comment on its definition for the ordering that matters.
  bool start_stream();
  void stop_stream();
  size_t push_audio(const int16_t* samples, size_t frames);

  SessionState state() const;
  std::string last_error() const;

  // A snapshot of what the transport is doing, for the diagnostics screen.
  // Semicolon-separated key=value pairs rather than a struct: the set of
  // interesting counters changes as the protocol is understood, and a string
  // does not require touching the JNI signature every time one is added.
  std::string stats_line() const;

  // Tone shaping, applied to everything that goes through push_audio.
  void set_audio_profile(int profile);
  int audio_profile() const;
  const Receiver& current_receiver() const { return receiver_; }

  // Volume in AirPlay's dB scale: -30.0 (quiet) to 0.0 (full), or -144 for
  // mute. Linear percentages map badly, so the helper is provided.
  bool set_volume_db(float db);
  static float percent_to_db(int percent);

 private:
  void set_state(SessionState s, const std::string& detail = {});
  SessionState authenticate();

  mutable std::mutex mu_;
  std::string device_id_;
  SessionState state_ = SessionState::kIdle;
  std::string last_error_;

  Receiver receiver_;
  dnssd::MdnsBrowser browser_;
  rtsp::RtspClient rtsp_;
  std::shared_ptr<PairingStore> store_;
  StateCallback on_state_;
  DiscoveryCallback on_discovery_;

  audio::AlacEncoder encoder_;
  std::unique_ptr<audio::RingBuffer> ring_;
  audio::Equalizer eq_;
  // Reused across blocks so a profile change costs no allocation per packet.
  std::vector<int16_t> scratch_;
  std::unique_ptr<rtp::RtpSender> sender_;
  rtp::PtpClock clock_;

  // The audio path. Owned here so the platform layer stays a thin shim: it
  // pushes PCM and nothing else.
  std::unique_ptr<rtp::AudioStreamer> streamer_;
  std::string session_uri_;
  int event_fd_ = -1;
};

}  // namespace resonate::airplay
