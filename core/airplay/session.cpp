#define RS_LOG_TAG "session"

#include "core/airplay/session.h"

#include <cmath>

#include "core/util/log.h"

namespace resonate::airplay {

const char* to_string(SessionState s) {
  switch (s) {
    case SessionState::kIdle:            return "idle";
    case SessionState::kDiscovering:     return "discovering";
    case SessionState::kConnecting:      return "connecting";
    case SessionState::kPairingRequired: return "pairing-required";
    case SessionState::kReady:           return "ready";
    case SessionState::kStreaming:       return "streaming";
    case SessionState::kError:           return "error";
  }
  return "?";
}

Session::Session(std::string device_id) : device_id_(std::move(device_id)) {
  // Two seconds of 44.1 kHz stereo: enough to ride out a GC pause or a
  // decoder hiccup without adding noticeable latency on top of AirPlay's own
  // buffer.
  ring_ = std::make_unique<audio::RingBuffer>(44100 * 2, 2);
}

Session::~Session() { disconnect(); }

void Session::set_pairing_store(std::shared_ptr<PairingStore> store) {
  std::lock_guard<std::mutex> lock(mu_);
  store_ = std::move(store);
}

void Session::set_state_callback(StateCallback cb) {
  std::lock_guard<std::mutex> lock(mu_);
  on_state_ = std::move(cb);
}

void Session::set_discovery_callback(DiscoveryCallback cb) {
  std::lock_guard<std::mutex> lock(mu_);
  on_discovery_ = std::move(cb);
}

void Session::set_state(SessionState s, const std::string& detail) {
  StateCallback cb;
  {
    std::lock_guard<std::mutex> lock(mu_);
    state_ = s;
    if (!detail.empty()) last_error_ = detail;
    cb = on_state_;
  }
  RS_INFO("state -> %s%s%s", to_string(s), detail.empty() ? "" : ": ",
          detail.c_str());
  if (cb) cb(s, detail);
}

SessionState Session::state() const {
  std::lock_guard<std::mutex> lock(mu_);
  return state_;
}

std::string Session::last_error() const {
  std::lock_guard<std::mutex> lock(mu_);
  return last_error_;
}

bool Session::start_discovery() {
  DiscoveryCallback cb;
  {
    std::lock_guard<std::mutex> lock(mu_);
    cb = on_discovery_;
  }
  browser_.set_callback([cb](const Receiver& r) {
    if (cb) cb(r);
  });
  if (!browser_.start()) {
    set_state(SessionState::kError, browser_.last_error());
    return false;
  }
  set_state(SessionState::kDiscovering);
  return true;
}

void Session::stop_discovery() { browser_.stop(); }

std::vector<Receiver> Session::receivers() const {
  return browser_.receivers();
}

SessionState Session::authenticate() {
  std::shared_ptr<PairingStore> store;
  std::string device_id;
  std::string receiver_id;
  {
    std::lock_guard<std::mutex> lock(mu_);
    store = store_;
    device_id = device_id_;
    receiver_id = receiver_.device_id.empty() ? receiver_.service_name
                                              : receiver_.device_id;
  }

  // Try a stored pairing first; only fall back to a PIN when there is none
  // or it has been invalidated on the receiver.
  if (store) {
    if (auto blob = store->load(receiver_id)) {
      if (auto identity = crypto::PairingIdentity::deserialize(*blob)) {
        const auto r = rtsp_.pair_verify(*identity);
        if (r == rtsp::ConnectStatus::kOk) {
          set_state(SessionState::kReady);
          return SessionState::kReady;
        }
        RS_WARN("stored pairing rejected (%s); discarding it",
                rtsp_.last_error().c_str());
        store->erase(receiver_id);
      }
    }
  }

  set_state(SessionState::kPairingRequired,
            "receiver needs pairing; enter the PIN it displays");
  return SessionState::kPairingRequired;
}

SessionState Session::connect(const Receiver& receiver) {
  disconnect();
  {
    std::lock_guard<std::mutex> lock(mu_);
    receiver_ = receiver;
  }
  set_state(SessionState::kConnecting);

  if (!receiver.usable()) {
    set_state(SessionState::kError, "receiver has no resolved address");
    return SessionState::kError;
  }

  if (!rtsp_.connect(receiver.address, receiver.port)) {
    set_state(SessionState::kError, rtsp_.last_error());
    return SessionState::kError;
  }

  return authenticate();
}

SessionState Session::pair_with_pin(const std::string& pin) {
  std::string device_id, receiver_id;
  std::shared_ptr<PairingStore> store;
  {
    std::lock_guard<std::mutex> lock(mu_);
    device_id = device_id_;
    receiver_id = receiver_.device_id.empty() ? receiver_.service_name
                                              : receiver_.device_id;
    store = store_;
  }

  const auto r = rtsp_.pair_setup(device_id, pin);
  if (r != rtsp::ConnectStatus::kOk) {
    set_state(SessionState::kError, rtsp_.last_error());
    return SessionState::kError;
  }

  if (store) store->save(receiver_id, rtsp_.identity().serialize());

  // pair-setup leaves the channel unencrypted; pair-verify establishes it.
  if (rtsp_.pair_verify(rtsp_.identity()) != rtsp::ConnectStatus::kOk) {
    set_state(SessionState::kError, rtsp_.last_error());
    return SessionState::kError;
  }

  set_state(SessionState::kReady);
  return SessionState::kReady;
}

void Session::disconnect() {
  stop_stream();
  rtsp_.close();
  if (state() != SessionState::kIdle) set_state(SessionState::kIdle);
}

bool Session::start_stream() {
  if (state() != SessionState::kReady) {
    set_state(SessionState::kError, "not ready to stream");
    return false;
  }
  // SETUP/RECORD and the UDP data path are wired up by the platform layer
  // once it has bound its own sockets; the session owns the encoder, the
  // buffer and the sequence state so that path stays thin.
  ring_->clear();
  set_state(SessionState::kStreaming);
  return true;
}

void Session::stop_stream() {
  if (state() == SessionState::kStreaming) {
    ring_->clear();
    set_state(SessionState::kReady);
  }
}

size_t Session::push_audio(const int16_t* samples, size_t frames) {
  return ring_->write(samples, frames);
}

float Session::percent_to_db(int percent) {
  if (percent <= 0) return -144.0f;      // AirPlay's mute sentinel
  if (percent >= 100) return 0.0f;
  // AirPlay's usable range is -30..0 dB. A straight linear map makes the
  // bottom half of the slider inaudible, so taper it logarithmically.
  const float fraction = static_cast<float>(percent) / 100.0f;
  return -30.0f + 30.0f * std::log10(1.0f + 9.0f * fraction);
}

bool Session::set_volume_db(float db) {
  if (!rtsp_.connected()) return false;
  rtsp::Request req;
  req.method = "SET_PARAMETER";
  req.uri = "rtsp://" + receiver_.address + "/stream";
  req.headers["Content-Type"] = "text/parameters";
  const std::string body = "volume: " + std::to_string(db) + "\r\n";
  req.body.assign(body.begin(), body.end());
  auto resp = rtsp_.exchange(req);
  return resp && resp->ok();
}

}  // namespace resonate::airplay
