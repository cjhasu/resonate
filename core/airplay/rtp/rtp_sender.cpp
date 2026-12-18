#define RS_LOG_TAG "rtp"

#include "core/airplay/rtp/rtp_sender.h"

#include <algorithm>

#include "core/airplay/crypto/primitives.h"
#include "core/util/log.h"

namespace resonate::rtp {

Bytes RtpHeader::serialize() const {
  Bytes out;
  put_u8(out, static_cast<uint8_t>(version << 6));
  put_u8(out, static_cast<uint8_t>((marker ? 0x80 : 0x00) | payload_type));
  put_be16(out, sequence);
  put_be32(out, timestamp);
  put_be32(out, ssrc);
  return out;
}

std::optional<RtpHeader> RtpHeader::parse(const uint8_t* data, size_t len) {
  if (len < 12) return std::nullopt;
  RtpHeader h;
  h.version = data[0] >> 6;
  if (h.version != 2) return std::nullopt;
  h.marker = (data[1] & 0x80) != 0;
  h.payload_type = data[1] & 0x7f;
  Reader r(data + 2, len - 2);
  h.sequence = r.be16();
  h.timestamp = r.be32();
  h.ssrc = r.be32();
  if (!r.ok()) return std::nullopt;
  return h;
}

RtpSender::RtpSender(uint32_t ssrc, StreamKeys keys)
    : ssrc_(ssrc), keys_(std::move(keys)) {}

void RtpSender::set_sequence(uint16_t seq) {
  sequence_ = seq;
  // The nonce counter is NOT the sequence number. A capture of pyatv
  // playing successfully shows its counter starting at 0 while its
  // sequence starts at 59804, so the receiver takes the nonce from the
  // 8-byte trailer and does not derive it from the RTP header.
}

void RtpSender::set_history_size(size_t packets) {
  history_limit_ = packets;
  if (history_.size() > history_limit_) {
    history_.erase(history_.begin(),
                   history_.begin() + (history_.size() - history_limit_));
  }
}

Bytes RtpSender::encrypt_payload(const Bytes& plain, const Bytes& header,
                                 uint64_t counter) const {
  switch (keys_.cipher) {
    case StreamCipher::kNone:
      return plain;

    case StreamCipher::kAesCtr: {
      auto out = crypto::aes128_ctr(keys_.key, keys_.iv, plain);
      if (!out) {
        RS_ERROR("AES-CTR failed; sending nothing rather than plaintext");
        return {};
      }
      return *out;
    }

    case StreamCipher::kChaCha20Poly1305: {
      // Nonce: four zero bytes then the counter, little-endian.
      Bytes nonce(4, 0);
      for (int i = 0; i < 8; ++i) {
        nonce.push_back(static_cast<uint8_t>(counter >> (i * 8)));
      }
      // AAD: header[4..12] -- the RTP timestamp and SSRC.
      if (header.size() < 12) return {};
      const Bytes aad(header.begin() + 4, header.begin() + 12);

      auto out = crypto::chacha20_poly1305_encrypt(keys_.key, nonce, aad, plain);
      if (!out) {
        RS_ERROR("ChaCha20-Poly1305 failed; dropping packet");
        return {};
      }
      // The receiver needs the counter to rebuild the nonce, so it rides
      // along after the tag.
      for (int i = 0; i < 8; ++i) {
        out->push_back(static_cast<uint8_t>(counter >> (i * 8)));
      }
      return *out;
    }
  }
  return {};
}

Bytes RtpSender::build_audio_packet(const Bytes& alac_frame,
                                    uint32_t rtp_timestamp, bool marker) {
  RtpHeader header;
  header.payload_type = kPayloadAudio;
  header.marker = marker;
  header.sequence = sequence_++;
  header.timestamp = rtp_timestamp;
  header.ssrc = ssrc_;

  Bytes packet = header.serialize();
  const uint64_t counter = packet_counter_++;
  const Bytes payload = encrypt_payload(alac_frame, packet, counter);
  if (payload.empty() && !alac_frame.empty()) return {};
  put_bytes(packet, payload);

  history_.emplace_back(header.sequence, packet);
  if (history_.size() > history_limit_) history_.erase(history_.begin());
  return packet;
}

std::optional<Bytes> RtpSender::resend(uint16_t sequence) const {
  for (auto it = history_.rbegin(); it != history_.rend(); ++it) {
    if (it->first == sequence) return it->second;
  }
  return std::nullopt;
}

}  // namespace resonate::rtp
