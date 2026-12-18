// PTP (IEEE 1588-2008) slave clock.
//
// AirPlay 2 receivers are the grandmaster: a HomePod's clock runs on its own
// uptime and bears no relation to wall-clock time, so the sender synchronises
// to the receiver rather than the other way round. Every RTP timestamp is
// expressed in the receiver's timebase.
//
// Only the slave side is implemented, and only the message types needed for
// the offset calculation.
#pragma once

#include <cstdint>
#include <optional>

#include "core/util/bytes.h"

namespace resonate::rtp {

inline constexpr uint16_t kPtpEventPort = 319;
inline constexpr uint16_t kPtpGeneralPort = 320;

enum class PtpMessageType : uint8_t {
  kSync = 0x0,
  kDelayReq = 0x1,
  kFollowUp = 0x8,
  kDelayResp = 0x9,
  kAnnounce = 0xb,
  kUnknown = 0xff,
};

struct PtpHeader {
  PtpMessageType type = PtpMessageType::kUnknown;
  uint8_t version = 2;
  uint16_t message_length = 0;
  uint8_t domain = 0;
  uint16_t flags = 0;
  int64_t correction = 0;  // scaled nanoseconds (×2^16)
  Bytes clock_identity;    // 8 bytes
  uint16_t port_number = 0;
  uint16_t sequence_id = 0;
  bool two_step() const { return (flags & 0x0200) != 0; }
};

struct PtpMessage {
  PtpHeader header;
  // Present on Sync (one-step), Follow_Up and Delay_Resp.
  std::optional<uint64_t> timestamp_ns;
  // Delay_Resp echoes the requesting port identity.
  Bytes requesting_clock_identity;
  uint16_t requesting_port_number = 0;
};

// Parses a PTP message. Returns nullopt if it is not valid PTPv2.
std::optional<PtpMessage> parse_ptp(const uint8_t* data, size_t len);
inline std::optional<PtpMessage> parse_ptp(const Bytes& b) {
  return parse_ptp(b.data(), b.size());
}

// ---------------------------------------------------------------------------
// Grandmaster side.
//
// AirPlay 2 inverts the usual arrangement: the sender is the PTP
// grandmaster and the receiver disciplines its clock to ours. A receiver
// that is offered no clock will accept SETUP and then never answer RECORD,
// because it has nothing to schedule playback against.
// ---------------------------------------------------------------------------

// flagField bits. A real AirPlay session runs PTP unicast between the two
// peers, with these set; sending to the multicast group with the unicast
// flag clear is a different mode that Apple receivers do not use.
inline constexpr uint16_t kFlagTwoStep = 0x0200;
inline constexpr uint16_t kFlagUnicast = 0x0400;
inline constexpr uint16_t kFlagPtpTimescale = 0x0008;

struct PtpMasterConfig {
  Bytes clock_identity;   // 8 bytes, unique to this sender
  uint16_t port_number = 32773;
  uint8_t domain = 0;
  // Observed from macOS: 250/240, against a HomePod's 248/247. Lower wins,
  // so the HomePod takes the grandmaster role and the sender slaves to it.
  uint8_t priority1 = 250;
  uint8_t priority2 = 240;
  // 0xF8 is the lowest-quality class; AirPlay senders advertise a good
  // clock so receivers prefer them over any other master on the network.
  uint8_t clock_class = 248;
  uint8_t time_source = 0xA0;  // internal oscillator
};

// Announce: "I am the grandmaster." Sent on the general port, ~1/s.
Bytes build_announce(const PtpMasterConfig& cfg, uint16_t sequence_id,
                     uint64_t origin_ns);

// Sync: sent on the event port, ~8/s, two-step so the precise departure
// time can follow once it is known.
Bytes build_sync(const PtpMasterConfig& cfg, uint16_t sequence_id);

// Follow_Up: carries the Sync's real departure time. General port.
Bytes build_follow_up(const PtpMasterConfig& cfg, uint16_t sequence_id,
                      uint64_t precise_origin_ns);

// Delay_Resp: answers a receiver's Delay_Req, echoing its port identity.
Bytes build_delay_resp(const PtpMasterConfig& cfg, uint16_t sequence_id,
                       uint64_t receive_ns,
                       const Bytes& requesting_clock_identity,
                       uint16_t requesting_port_number);

// Builds a Delay_Req to send on the event port.
Bytes build_delay_req(const Bytes& clock_identity, uint16_t port_number,
                      uint16_t sequence_id, uint8_t domain = 0);

// Tracks the offset between the local monotonic clock and the grandmaster.
//
// Usage per cycle:
//   on_sync(t2)                     local arrival of Sync
//   on_follow_up(t1)                master's precise origin timestamp
//   on_delay_req_sent(t3)           local departure of Delay_Req
//   on_delay_resp(t4)               master's arrival timestamp
class PtpClock {
 public:
  void on_sync(uint64_t local_rx_ns, uint16_t sequence_id);
  void on_follow_up(uint64_t master_tx_ns, uint16_t sequence_id);
  void on_delay_req_sent(uint64_t local_tx_ns, uint16_t sequence_id);
  void on_delay_resp(uint64_t master_rx_ns, uint16_t sequence_id);

  // True once a full four-timestamp cycle has completed, giving a path
  // delay as well as an offset.
  bool synchronised() const { return samples_ > 0; }

  // True once Sync and Follow_Up have given us an offset, before any delay
  // exchange. On a LAN the one-way delay is well under a millisecond, so
  // this offset is already good enough to anchor audio; waiting for the
  // full cycle is the difference between sub-millisecond and sub-tenth.
  bool has_offset() const { return have_offset_; }
  uint32_t samples() const { return samples_; }

  // offsetFromMaster, in the IEEE 1588 sense: local_time - master_time.
  // So master_time = local_time - offset_ns(). Use the helpers below rather
  // than applying the sign by hand; getting it backwards puts the stream a
  // full offset out and the receiver simply drops every packet.
  int64_t offset_ns() const { return offset_ns_; }
  int64_t path_delay_ns() const { return delay_ns_; }

  uint64_t to_master(uint64_t local_ns) const {
    return static_cast<uint64_t>(static_cast<int64_t>(local_ns) - offset_ns_);
  }
  uint64_t to_local(uint64_t master_ns) const {
    return static_cast<uint64_t>(static_cast<int64_t>(master_ns) + offset_ns_);
  }

  void reset();

  // Current monotonic time in nanoseconds.
  static uint64_t now_ns();

 private:
  void try_complete();

  // Pending timestamps for the cycle in flight.
  std::optional<uint64_t> t1_, t2_, t3_, t4_;
  uint16_t sync_seq_ = 0;
  uint16_t delay_seq_ = 0;

  int64_t offset_ns_ = 0;
  int64_t delay_ns_ = 0;
  uint32_t samples_ = 0;
  bool have_offset_ = false;
};

}  // namespace resonate::rtp
