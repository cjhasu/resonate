#define RS_LOG_TAG "ptp"

#include "core/airplay/rtp/ptp_clock.h"

#include <time.h>

#include "core/util/log.h"

namespace resonate::rtp {
namespace {

constexpr size_t kPtpHeaderSize = 34;
constexpr size_t kTimestampSize = 10;

uint64_t read_timestamp(const uint8_t* p) {
  // 48-bit seconds followed by 32-bit nanoseconds.
  uint64_t seconds = 0;
  for (int i = 0; i < 6; ++i) seconds = seconds << 8 | p[i];
  uint32_t nanos = static_cast<uint32_t>(p[6]) << 24 |
                   static_cast<uint32_t>(p[7]) << 16 |
                   static_cast<uint32_t>(p[8]) << 8 | p[9];
  return seconds * 1000000000ull + nanos;
}

void put_timestamp(Bytes& out, uint64_t ns) {
  const uint64_t seconds = ns / 1000000000ull;
  const uint32_t nanos = static_cast<uint32_t>(ns % 1000000000ull);
  for (int i = 5; i >= 0; --i) {
    out.push_back(static_cast<uint8_t>(seconds >> (i * 8)));
  }
  put_be32(out, nanos);
}

}  // namespace

namespace {

// Shared 34-byte header. `control` and `log_interval` are per-message-type
// legacy fields that receivers still check.
void put_ptp_header(Bytes& out, PtpMessageType type, const PtpMasterConfig& cfg,
                    uint16_t message_length, uint16_t flags,
                    uint16_t sequence_id, uint8_t control,
                    int8_t log_interval) {
  // IEEE 802.1AS / gPTP (transportSpecific = 1) as used by AirPlay 2.
  put_u8(out, static_cast<uint8_t>(0x10 | static_cast<uint8_t>(type)));
  put_u8(out, 0x02);  // PTP version 2
  put_be16(out, message_length);
  put_u8(out, cfg.domain);
  put_u8(out, 0);
  put_be16(out, flags);
  put_be64(out, 0);  // correction field
  put_be32(out, 0);  // reserved

  Bytes id = cfg.clock_identity;
  id.resize(8, 0);
  put_bytes(out, id);
  put_be16(out, cfg.port_number);
  put_be16(out, sequence_id);
  put_u8(out, control);
  put_u8(out, static_cast<uint8_t>(log_interval));
}

void put_ts(Bytes& out, uint64_t ns) {
  const uint64_t seconds = ns / 1000000000ull;
  for (int i = 5; i >= 0; --i) {
    out.push_back(static_cast<uint8_t>(seconds >> (i * 8)));
  }
  put_be32(out, static_cast<uint32_t>(ns % 1000000000ull));
}

}  // namespace

Bytes build_announce(const PtpMasterConfig& cfg, uint16_t sequence_id,
                     uint64_t origin_ns) {
  Bytes out;
  // unicast + ptpTimescale, and logMessageInterval -2, matching what a
  // macOS sender puts on the wire.
  put_ptp_header(out, PtpMessageType::kAnnounce, cfg, 64,
                 kFlagUnicast | kFlagPtpTimescale, sequence_id, 0x05, -2);
  put_ts(out, origin_ns);
  put_be16(out, 37);             // currentUtcOffset
  put_u8(out, 0);                // reserved
  put_u8(out, cfg.priority1);
  put_u8(out, cfg.clock_class);
  put_u8(out, 0x21);             // clockAccuracy
  put_be16(out, 17258);          // offsetScaledLogVariance
  put_u8(out, cfg.priority2);
  Bytes id = cfg.clock_identity;
  id.resize(8, 0);
  put_bytes(out, id);            // grandmasterIdentity
  put_be16(out, 0);              // stepsRemoved
  put_u8(out, cfg.time_source);
  return out;
}

Bytes build_sync(const PtpMasterConfig& cfg, uint16_t sequence_id) {
  Bytes out;
  // twoStepFlag: the precise departure time comes in the Follow_Up, which
  // is the only honest option without hardware timestamping.
  put_ptp_header(out, PtpMessageType::kSync, cfg, 44,
                 kFlagTwoStep | kFlagUnicast | kFlagPtpTimescale, sequence_id,
                 0x00, -3);
  put_ts(out, 0);  // originTimestamp unused in two-step mode
  return out;
}

Bytes build_follow_up(const PtpMasterConfig& cfg, uint16_t sequence_id,
                      uint64_t precise_origin_ns) {
  Bytes out;
  put_ptp_header(out, PtpMessageType::kFollowUp, cfg, 44,
                 kFlagUnicast | kFlagPtpTimescale, sequence_id, 0x02, -3);
  put_ts(out, precise_origin_ns);
  return out;
}

Bytes build_delay_resp(const PtpMasterConfig& cfg, uint16_t sequence_id,
                       uint64_t receive_ns,
                       const Bytes& requesting_clock_identity,
                       uint16_t requesting_port_number) {
  Bytes out;
  put_ptp_header(out, PtpMessageType::kDelayResp, cfg, 54,
                 kFlagUnicast | kFlagPtpTimescale, sequence_id, 0x03, 0x7f);
  put_ts(out, receive_ns);
  Bytes id = requesting_clock_identity;
  id.resize(8, 0);
  put_bytes(out, id);
  put_be16(out, requesting_port_number);
  return out;
}

std::optional<PtpMessage> parse_ptp(const uint8_t* data, size_t len) {
  if (len < kPtpHeaderSize) return std::nullopt;

  PtpMessage msg;
  PtpHeader& h = msg.header;
  h.type = static_cast<PtpMessageType>(data[0] & 0x0f);
  h.version = data[1] & 0x0f;
  if (h.version != 2) return std::nullopt;

  Reader r(data, len);
  r.skip(2);
  h.message_length = r.be16();
  h.domain = r.u8();
  r.skip(1);
  h.flags = r.be16();
  h.correction = static_cast<int64_t>(r.be64());
  r.skip(4);
  h.clock_identity = r.take(8);
  h.port_number = r.be16();
  h.sequence_id = r.be16();
  r.skip(2);  // control field + log message interval
  if (!r.ok()) return std::nullopt;

  switch (h.type) {
    case PtpMessageType::kSync:
    case PtpMessageType::kFollowUp:
    case PtpMessageType::kDelayResp:
      if (len >= kPtpHeaderSize + kTimestampSize) {
        uint64_t ts = read_timestamp(data + kPtpHeaderSize);
        if (h.type == PtpMessageType::kFollowUp ||
            h.type == PtpMessageType::kDelayResp) {
          // Apple gPTP carries sub-message residence/turnaround time in
          // correctionField (scaled ns = ns * 2^16); Delay_Resp in particular
          // places t4 - Sync.t1 there.
          const int64_t corr_ns = h.correction >> 16;
          if (corr_ns >= 0) {
            ts += static_cast<uint64_t>(corr_ns);
          } else if (static_cast<uint64_t>(-corr_ns) <= ts) {
            ts -= static_cast<uint64_t>(-corr_ns);
          }
        }
        msg.timestamp_ns = ts;
      }
      break;
    default:
      break;
  }

  if (h.type == PtpMessageType::kDelayResp &&
      len >= kPtpHeaderSize + kTimestampSize + 10) {
    const uint8_t* p = data + kPtpHeaderSize + kTimestampSize;
    msg.requesting_clock_identity.assign(p, p + 8);
    msg.requesting_port_number = static_cast<uint16_t>(p[8] << 8 | p[9]);
  }

  return msg;
}

Bytes build_delay_req(const Bytes& clock_identity, uint16_t port_number,
                      uint16_t sequence_id, uint8_t domain) {
  Bytes out;
  out.reserve(kPtpHeaderSize + kTimestampSize);

  // IEEE 802.1AS / gPTP (transportSpecific = 1) as used by AirPlay 2.
  put_u8(out, static_cast<uint8_t>(0x10 | static_cast<uint8_t>(PtpMessageType::kDelayReq)));
  put_u8(out, 0x02);  // PTP version 2
  put_be16(out, static_cast<uint16_t>(kPtpHeaderSize + kTimestampSize));
  put_u8(out, domain);
  put_u8(out, 0);
  put_be16(out, kFlagUnicast | kFlagPtpTimescale);
  put_be64(out, 0);   // correction field
  put_be32(out, 0);   // reserved

  Bytes id = clock_identity;
  id.resize(8, 0);
  put_bytes(out, id);
  put_be16(out, port_number);
  put_be16(out, sequence_id);
  put_u8(out, 0x00);  // control field: matches macOS gPTP capture
  put_u8(out, static_cast<uint8_t>(int8_t{-3}));  // log message interval (-3)

  // Origin timestamp is zero; the real departure time is taken locally.
  put_timestamp(out, 0);
  return out;
}

uint64_t PtpClock::now_ns() {
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull +
         static_cast<uint64_t>(ts.tv_nsec);
}

void PtpClock::on_sync(uint64_t local_rx_ns, uint16_t sequence_id) {
  // A new Sync starts a new cycle.
  sync_seq_ = sequence_id;
  t2_ = local_rx_ns;
  t1_.reset();
  try_complete();
}

void PtpClock::on_follow_up(uint64_t master_tx_ns, uint16_t sequence_id) {
  if (sequence_id != sync_seq_) {
    RS_TRACE("follow-up seq %u does not match sync %u", sequence_id, sync_seq_);
    return;
  }
  t1_ = master_tx_ns;
  try_complete();
}

void PtpClock::on_delay_req_sent(uint64_t local_tx_ns, uint16_t sequence_id) {
  delay_seq_ = sequence_id;
  t3_ = local_tx_ns;
  t4_.reset();
}

void PtpClock::on_delay_resp(uint64_t master_rx_ns, uint16_t sequence_id) {
  if (sequence_id != delay_seq_) return;
  t4_ = master_rx_ns;
  try_complete();
}

void PtpClock::try_complete() {
  if (!t1_ || !t2_) return;

  // Offset alone is usable before the delay exchange completes; it just
  // carries the one-way path delay as error.
  const int64_t forward = static_cast<int64_t>(*t2_) - static_cast<int64_t>(*t1_);

  if (t3_ && t4_) {
    const int64_t reverse =
        static_cast<int64_t>(*t4_) - static_cast<int64_t>(*t3_);
    offset_ns_ = (forward - reverse) / 2;
    delay_ns_ = (forward + reverse) / 2;
    ++samples_;
    // Consume the delay pair; the next cycle needs a fresh exchange.
    t3_.reset();
    t4_.reset();
  } else if (samples_ == 0) {
    offset_ns_ = forward;
  }
  have_offset_ = true;
}

void PtpClock::reset() {
  t1_.reset();
  t2_.reset();
  t3_.reset();
  t4_.reset();
  offset_ns_ = 0;
  delay_ns_ = 0;
  samples_ = 0;
  have_offset_ = false;
}

}  // namespace resonate::rtp
