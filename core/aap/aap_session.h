// Drives the AAP control channel: opening handshake, feature unlock,
// notification subscription, then steady-state command/event exchange.
//
// The session owns no socket. The platform layer pumps it:
//
//   session.start();                       // queues the opening frames
//   while (auto f = session.next_outbound()) write_l2cap(*f);
//   session.on_inbound(buf, n);            // feeds a received frame
//
// That keeps the state machine testable without Bluetooth, and lets Android
// run the socket on its own thread.
#pragma once

#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <vector>

#include "core/aap/aap_codec.h"

namespace resonate::aap {

enum class SessionState {
  kIdle,
  kHandshakeSent,
  kReady,
  kFailed,
};

// Last-known device state, updated from pushed notifications.
struct DeviceState {
  std::optional<NoiseControl> noise_control;
  std::optional<BatteryEntry> left;
  std::optional<BatteryEntry> right;
  std::optional<BatteryEntry> charging_case;
  std::optional<EarStatus> primary_ear;
  std::optional<EarStatus> secondary_ear;

  // True when both buds report in-ear; what auto-pause keys off.
  bool both_in_ear() const;
  // True when either bud was in an ear and now is not.
  bool any_in_ear() const;
};

class Session {
 public:
  using EventCallback = std::function<void(const Event&)>;
  using StateCallback = std::function<void(const DeviceState&)>;

  Session();

  // Queues handshake, feature-flag and notification-filter frames.
  void start();
  void reset();

  SessionState state() const;
  DeviceState device_state() const;

  // Pops the next frame the caller should write to the L2CAP socket.
  std::optional<Bytes> next_outbound();
  bool has_outbound() const;

  // Feeds one complete inbound L2CAP frame.
  void on_inbound(const uint8_t* data, size_t len);
  void on_inbound(const Bytes& b) { on_inbound(b.data(), b.size()); }

  // Commands. Each queues a frame; call next_outbound() to drain.
  void set_noise_control(NoiseControl mode);
  void set_conversational_awareness(bool enabled);
  void set_ear_detection(bool enabled);
  void send_raw(const Bytes& frame);

  // Cycles off -> anc -> transparency -> adaptive, matching the stem gesture.
  NoiseControl cycle_noise_control();

  void set_event_callback(EventCallback cb);
  void set_state_callback(StateCallback cb);

 private:
  void queue(Bytes frame);
  void apply(const Event& ev);

  mutable std::mutex mu_;
  SessionState state_ = SessionState::kIdle;
  DeviceState device_;
  std::deque<Bytes> outbound_;
  EventCallback on_event_;
  StateCallback on_state_;
};

}  // namespace resonate::aap
