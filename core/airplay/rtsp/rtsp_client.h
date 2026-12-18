// RTSP client for AirPlay 2.
//
// Three layers, separated so the top two are testable without a socket:
//
//   Message   — RTSP request/response text framing
//   EncryptedChannel — the ChaCha20-Poly1305 record layer that pair-verify
//                      switches on; every record is a 2-byte little-endian
//                      length (used as AAD) followed by ciphertext + tag,
//                      with a per-direction counter nonce
//   RtspClient — the socket, plus the AirPlay request sequence
#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "core/airplay/crypto/pairing.h"
#include "core/airplay/receiver.h"
#include "core/airplay/rtsp/plist.h"
#include "core/util/bytes.h"

namespace resonate::rtsp {

struct Request {
  std::string method;
  std::string uri;
  // AirPlay 2 receivers are picky here: the media session speaks RTSP/1.0,
  // but the /pair-setup and /pair-verify endpoints are plain HTTP on some
  // firmware. Which one a given receiver accepts is not advertised.
  std::string protocol = "RTSP/1.0";
  std::map<std::string, std::string> headers;
  Bytes body;

  Bytes serialize(uint32_t cseq) const;
};

struct Response {
  int status = 0;
  std::string reason;
  std::map<std::string, std::string> headers;
  Bytes body;

  bool ok() const { return status >= 200 && status < 300; }
  std::string header(const std::string& name) const;

  // Parses one response. `consumed` receives the number of bytes used.
  // Returns nullopt when more data is needed (not an error).
  static std::optional<Response> parse(const uint8_t* data, size_t len,
                                       size_t* consumed);
};

// The post-pair-verify record layer.
class EncryptedChannel {
 public:
  EncryptedChannel(Bytes write_key, Bytes read_key);

  // Wraps plaintext into one or more records (records cap at 1024 bytes of
  // plaintext, as HAP specifies).
  Bytes seal(const Bytes& plaintext);

  // Feeds ciphertext in; appends any complete decrypted records to `out`.
  // Returns false if a record fails to authenticate — the session must then
  // be torn down, never retried.
  bool open(const uint8_t* data, size_t len, Bytes* out);

 private:
  Bytes write_key_, read_key_;
  uint64_t write_counter_ = 0;
  uint64_t read_counter_ = 0;
  Bytes inbox_;
};

// Result of a connection attempt, kept separate from the transport so the
// caller can report precisely what failed.
enum class ConnectStatus {
  kOk,
  kSocketFailed,
  kPairVerifyFailed,
  kPairingRequired,  // no stored identity, or the receiver rejected it
  kProtocolError,
};

const char* to_string(ConnectStatus s);

class RtspClient {
 public:
  RtspClient();
  ~RtspClient();

  RtspClient(const RtspClient&) = delete;
  RtspClient& operator=(const RtspClient&) = delete;

  // Opens the TCP connection. Does not pair.
  bool connect(const std::string& host, uint16_t port, int timeout_ms = 5000);
  void close();
  bool connected() const { return fd_ >= 0; }

  // GET /info — works before pairing and confirms the receiver is reachable.
  std::optional<Response> get_info();

  // How to shape the pairing requests. Receivers differ, and a mismatch
  // shows up as a bare HTTP 400 with no explanation, so these are knobs
  // rather than constants.
  struct PairingOptions {
    // X-Apple-HKP selects the pairing variant. 4 is full HomeKit pairing
    // with persistent keys; 3 is transient (session only); 0 omits the
    // header entirely, which older receivers want.
    int hkp = 4;
    std::string protocol = "RTSP/1.0";
    bool transient = false;
    std::string user_agent = "AirPlay/770.8.1";
  };

  void set_pairing_options(const PairingOptions& options) {
    pairing_ = options;
  }
  const PairingOptions& pairing_options() const { return pairing_; }

  // Body of the last failed pairing reply, if the receiver sent one.
  const Bytes& last_response_body() const { return last_body_; }

  // Asks the receiver to display a pairing code. Screenless devices treat
  // this as a no-op; televisions and Apple TVs put a 4-digit code on screen.
  // Harmless to call, and required before a displayed-PIN pair-setup.
  bool pair_pin_start();

  // Runs pair-setup. `pin` may be empty when the receiver does not require
  // one (the common case for a HomePod on the same iCloud network is that it
  // does). On success the identity is in identity().
  ConnectStatus pair_setup(const std::string& device_id, const std::string& pin);

  // Runs pair-verify with a stored identity and switches on encryption.
  ConnectStatus pair_verify(const crypto::PairingIdentity& identity);

  const crypto::PairingIdentity& identity() const { return identity_; }
  const crypto::SessionKeys& session_keys() const { return session_keys_; }

  // Headers a real sender puts on every request: a plausible User-Agent and
  // the DACP-ID / Active-Remote / Client-Instance trio. A HomePod answers
  // pyatv's NTP session SETUP and ignores ours, and these are among the few
  // remaining differences -- AirPlay gates behaviour on client identity.
  // A working sender sends no CSeq on its pairing POSTs, so its session
  // SETUP arrives as CSeq 1. Ours counts every exchange and arrives at 4 or
  // 5. The receiver answers our PTP setup at any CSeq, so this is a long
  // shot -- but it is the last difference left in the request.
  void reset_cseq(uint32_t next) { cseq_ = next; }

  void set_client_headers(const std::string& user_agent,
                          const std::string& dacp_id,
                          const std::string& active_remote);
  bool encrypted() const { return channel_ != nullptr; }

  // Sends a request and waits for the matching response.
  std::optional<Response> exchange(const Request& req);

  // --- stream negotiation, after pair-verify ---
  // Each posts a binary plist and parses the reply. `error` carries the
  // receiver's status line when it refuses, which is the only diagnostic
  // AirPlay gives for a malformed SETUP.
  std::optional<plist::ValuePtr> post_plist(const std::string& method,
                                            const std::string& uri,
                                            const plist::ValuePtr& body);

  std::optional<plist::ValuePtr> get_info_plist();

  bool record(const std::string& session_uri, uint16_t rtp_seq,
              uint32_t rtp_time);
  bool teardown(const std::string& session_uri);

  // Buffered streams do not start on RECORD alone: SETRATEANCHORTIME maps
  // an RTP timestamp onto the shared clock and sets the playback rate.
  // Until it arrives the receiver accepts the TCP connection but never
  // reads from it, so the sender blocks once the socket buffer fills.
  bool set_rate_anchor(const std::string& session_uri, double rate,
                       uint32_t rtp_time, uint64_t network_time_ns,
                       const Bytes& clock_identity);

  int last_status() const { return last_status_; }

  const std::string& last_error() const { return last_error_; }

 private:
  bool send_all(const Bytes& data);
  std::optional<Response> read_response();
  std::optional<Response> post_tlv(const std::string& path, const Bytes& tlv);

  int fd_ = -1;
  uint32_t cseq_ = 1;
  std::string host_;
  std::string client_id_;
  Bytes read_buffer_;
  std::unique_ptr<EncryptedChannel> channel_;
  crypto::PairingIdentity identity_;
  crypto::SessionKeys session_keys_;
  std::map<std::string, std::string> client_headers_;
  std::string last_error_;
  int last_status_ = 0;
  Bytes last_body_;
  PairingOptions pairing_;
};

}  // namespace resonate::rtsp
