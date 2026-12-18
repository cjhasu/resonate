#define RS_LOG_TAG "aap"

#include "core/aap/aap_session.h"

#include "core/util/log.h"

namespace resonate::aap {

bool DeviceState::both_in_ear() const {
  return primary_ear && secondary_ear && *primary_ear == EarStatus::kInEar &&
         *secondary_ear == EarStatus::kInEar;
}

bool DeviceState::any_in_ear() const {
  return (primary_ear && *primary_ear == EarStatus::kInEar) ||
         (secondary_ear && *secondary_ear == EarStatus::kInEar);
}

Session::Session() = default;

void Session::queue(Bytes frame) { outbound_.push_back(std::move(frame)); }

void Session::start() {
  std::lock_guard<std::mutex> lock(mu_);
  outbound_.clear();
  queue(encode_handshake());
  queue(encode_feature_flags());
  queue(encode_notification_filter());
  state_ = SessionState::kHandshakeSent;
  RS_INFO("session start: queued handshake + feature flags + filter");
}

void Session::reset() {
  std::lock_guard<std::mutex> lock(mu_);
  outbound_.clear();
  device_ = DeviceState{};
  state_ = SessionState::kIdle;
}

SessionState Session::state() const {
  std::lock_guard<std::mutex> lock(mu_);
  return state_;
}

DeviceState Session::device_state() const {
  std::lock_guard<std::mutex> lock(mu_);
  return device_;
}

bool Session::has_outbound() const {
  std::lock_guard<std::mutex> lock(mu_);
  return !outbound_.empty();
}

std::optional<Bytes> Session::next_outbound() {
  std::lock_guard<std::mutex> lock(mu_);
  if (outbound_.empty()) return std::nullopt;
  Bytes f = std::move(outbound_.front());
  outbound_.pop_front();
  return f;
}

void Session::on_inbound(const uint8_t* data, size_t len) {
  auto decoded = decode(data, len);
  if (!decoded) {
    RS_DEBUG("dropped malformed frame (%zu bytes)", len);
    return;
  }

  EventCallback ev_cb;
  StateCallback st_cb;
  DeviceState snapshot;
  {
    std::lock_guard<std::mutex> lock(mu_);
    apply(*decoded);
    snapshot = device_;
    ev_cb = on_event_;
    st_cb = on_state_;
  }

  // Callbacks run outside the lock: they commonly call back into the session
  // (for example auto-pausing, which queues a frame).
  if (ev_cb) ev_cb(*decoded);
  if (st_cb) st_cb(snapshot);
}

void Session::apply(const Event& ev) {
  switch (ev.kind) {
    case EventKind::kHandshakeAck:
      if (state_ == SessionState::kHandshakeSent) {
        state_ = SessionState::kReady;
        RS_INFO("handshake acknowledged");
      }
      break;

    case EventKind::kBattery:
      for (const auto& b : ev.battery) {
        switch (b.component) {
          case Component::kLeft:   device_.left = b; break;
          case Component::kRight:  device_.right = b; break;
          case Component::kCase:   device_.charging_case = b; break;
          case Component::kSingle: device_.left = b; break;
          default: break;
        }
      }
      // Any notification implies the channel is live, even if the explicit
      // handshake ack was missed.
      if (state_ == SessionState::kHandshakeSent) state_ = SessionState::kReady;
      break;

    case EventKind::kEarDetection:
      device_.primary_ear = ev.primary;
      device_.secondary_ear = ev.secondary;
      if (state_ == SessionState::kHandshakeSent) state_ = SessionState::kReady;
      break;

    case EventKind::kNoiseControlChanged:
      device_.noise_control = ev.noise_control;
      if (state_ == SessionState::kHandshakeSent) state_ = SessionState::kReady;
      break;

    default:
      break;
  }
}

void Session::set_noise_control(NoiseControl mode) {
  std::lock_guard<std::mutex> lock(mu_);
  queue(encode_noise_control(mode));
  // Optimistic: the buds echo the setting back and apply() confirms it.
  device_.noise_control = mode;
}

void Session::set_conversational_awareness(bool enabled) {
  std::lock_guard<std::mutex> lock(mu_);
  queue(encode_conversational_awareness(enabled));
}

void Session::set_ear_detection(bool enabled) {
  std::lock_guard<std::mutex> lock(mu_);
  queue(encode_ear_detection(enabled));
}

void Session::send_raw(const Bytes& frame) {
  std::lock_guard<std::mutex> lock(mu_);
  queue(frame);
}

NoiseControl Session::cycle_noise_control() {
  std::lock_guard<std::mutex> lock(mu_);
  NoiseControl current = device_.noise_control.value_or(NoiseControl::kOff);
  NoiseControl next;
  switch (current) {
    case NoiseControl::kOff:               next = NoiseControl::kNoiseCancellation; break;
    case NoiseControl::kNoiseCancellation: next = NoiseControl::kTransparency; break;
    case NoiseControl::kTransparency:      next = NoiseControl::kAdaptive; break;
    case NoiseControl::kAdaptive:          next = NoiseControl::kOff; break;
  }
  queue(encode_noise_control(next));
  device_.noise_control = next;
  return next;
}

void Session::set_event_callback(EventCallback cb) {
  std::lock_guard<std::mutex> lock(mu_);
  on_event_ = std::move(cb);
}

void Session::set_state_callback(StateCallback cb) {
  std::lock_guard<std::mutex> lock(mu_);
  on_state_ = std::move(cb);
}

}  // namespace resonate::aap
