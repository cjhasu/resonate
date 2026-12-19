#define RS_LOG_TAG "rtsp"

#include "core/airplay/rtsp/rtsp_client.h"

#include <map>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>

#include "core/util/log.h"

namespace resonate::rtsp {
namespace {

constexpr size_t kMaxRecordPlaintext = 1024;

std::string lower(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(),
                 [](unsigned char c) { return std::tolower(c); });
  return s;
}

std::string trim(const std::string& s) {
  size_t b = s.find_first_not_of(" \t\r\n");
  if (b == std::string::npos) return {};
  size_t e = s.find_last_not_of(" \t\r\n");
  return s.substr(b, e - b + 1);
}

}  // namespace

const char* to_string(ConnectStatus s) {
  switch (s) {
    case ConnectStatus::kOk:              return "ok";
    case ConnectStatus::kSocketFailed:    return "socket-failed";
    case ConnectStatus::kPairVerifyFailed:return "pair-verify-failed";
    case ConnectStatus::kPairingRequired: return "pairing-required";
    case ConnectStatus::kProtocolError:   return "protocol-error";
  }
  return "?";
}

// --- Request / Response -----------------------------------------------------

Bytes Request::serialize(uint32_t cseq) const {
  std::string head = method + " " + uri + " " + protocol + "\r\n";
  head += "CSeq: " + std::to_string(cseq) + "\r\n";
  for (const auto& kv : headers) {
    head += kv.first + ": " + kv.second + "\r\n";
  }
  if (!body.empty()) {
    head += "Content-Length: " + std::to_string(body.size()) + "\r\n";
  }
  head += "\r\n";

  Bytes out(head.begin(), head.end());
  put_bytes(out, body);
  return out;
}

std::string Response::header(const std::string& name) const {
  auto it = headers.find(lower(name));
  return it == headers.end() ? std::string() : it->second;
}

std::optional<Response> Response::parse(const uint8_t* data, size_t len,
                                        size_t* consumed) {
  const std::string text(reinterpret_cast<const char*>(data),
                         std::min<size_t>(len, 64 * 1024));
  const size_t header_end = text.find("\r\n\r\n");
  if (header_end == std::string::npos) return std::nullopt;  // need more

  Response resp;
  size_t pos = 0;

  // Status line: "RTSP/1.0 200 OK"
  const size_t line_end = text.find("\r\n", pos);
  const std::string status_line = text.substr(pos, line_end - pos);
  const size_t sp1 = status_line.find(' ');
  if (sp1 == std::string::npos) return std::nullopt;
  const size_t sp2 = status_line.find(' ', sp1 + 1);
  resp.status = atoi(status_line.substr(sp1 + 1).c_str());
  if (sp2 != std::string::npos) resp.reason = status_line.substr(sp2 + 1);
  pos = line_end + 2;

  while (pos < header_end) {
    const size_t eol = text.find("\r\n", pos);
    const std::string line = text.substr(pos, eol - pos);
    const size_t colon = line.find(':');
    if (colon != std::string::npos) {
      resp.headers[lower(trim(line.substr(0, colon)))] =
          trim(line.substr(colon + 1));
    }
    pos = eol + 2;
  }

  const size_t body_start = header_end + 4;
  size_t content_length = 0;
  auto it = resp.headers.find("content-length");
  if (it != resp.headers.end()) {
    content_length = static_cast<size_t>(atoll(it->second.c_str()));
  }

  if (len < body_start + content_length) return std::nullopt;  // need more
  resp.body.assign(data + body_start, data + body_start + content_length);
  if (consumed) *consumed = body_start + content_length;
  return resp;
}

// --- EncryptedChannel -------------------------------------------------------

EncryptedChannel::EncryptedChannel(Bytes write_key, Bytes read_key)
    : write_key_(std::move(write_key)), read_key_(std::move(read_key)) {}

Bytes EncryptedChannel::seal(const Bytes& plaintext) {
  Bytes out;
  size_t offset = 0;
  while (offset < plaintext.size()) {
    const size_t chunk =
        std::min(kMaxRecordPlaintext, plaintext.size() - offset);

    // The 2-byte length prefix doubles as the AEAD associated data, which is
    // what stops an attacker re-cutting the stream into different records.
    Bytes aad;
    put_le16(aad, static_cast<uint16_t>(chunk));

    const Bytes body(plaintext.begin() + offset,
                     plaintext.begin() + offset + chunk);
    auto sealed = crypto::chacha20_poly1305_encrypt(
        write_key_, crypto::build_hap_nonce(write_counter_++), aad, body);
    if (!sealed) return {};

    put_bytes(out, aad);
    put_bytes(out, *sealed);
    offset += chunk;
  }
  return out;
}

bool EncryptedChannel::open(const uint8_t* data, size_t len, Bytes* out) {
  inbox_.insert(inbox_.end(), data, data + len);

  size_t pos = 0;
  while (inbox_.size() - pos >= 2) {
    const uint16_t body_len =
        static_cast<uint16_t>(inbox_[pos] | inbox_[pos + 1] << 8);
    const size_t record_len = 2 + body_len + 16;
    if (inbox_.size() - pos < record_len) break;  // wait for the rest

    Bytes aad(inbox_.begin() + pos, inbox_.begin() + pos + 2);
    Bytes ciphertext(inbox_.begin() + pos + 2,
                     inbox_.begin() + pos + record_len);

    auto plain = crypto::chacha20_poly1305_decrypt(
        read_key_, crypto::build_hap_nonce(read_counter_), aad, ciphertext);
    if (!plain) {
      RS_ERROR("record %llu failed to authenticate",
               static_cast<unsigned long long>(read_counter_));
      return false;
    }
    ++read_counter_;
    put_bytes(*out, *plain);
    pos += record_len;
  }

  inbox_.erase(inbox_.begin(), inbox_.begin() + pos);
  return true;
}

// --- RtspClient -------------------------------------------------------------

RtspClient::RtspClient() = default;
RtspClient::~RtspClient() { close(); }

bool RtspClient::connect(const std::string& host, uint16_t port,
                         int timeout_ms) {
  close();
  host_ = host;

  fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd_ < 0) {
    last_error_ = std::string("socket: ") + strerror(errno);
    return false;
  }

  int yes = 1;
  ::setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes));

  timeval tv{};
  tv.tv_sec = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;
  ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  ::setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
    last_error_ = "bad address: " + host;
    close();
    return false;
  }

  if (::connect(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
    last_error_ = std::string("connect: ") + strerror(errno);
    close();
    return false;
  }

  RS_INFO("connected to %s:%u", host.c_str(), port);
  return true;
}

void RtspClient::close() {
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
  channel_.reset();
  read_buffer_.clear();
  cseq_ = 1;
}

bool RtspClient::send_all(const Bytes& data) {
  size_t sent = 0;
  while (sent < data.size()) {
    const ssize_t n = ::send(fd_, data.data() + sent, data.size() - sent, 0);
    if (n <= 0) {
      if (errno == EINTR) continue;
      // EPIPE means the receiver closed the session while we were not
      // looking -- after a stall, a timeout, or another sender taking over.
      // "Broken pipe" is accurate and tells the user nothing, so name the
      // thing that actually happened.
      last_error_ = errno == EPIPE
                        ? std::string("the receiver closed the connection")
                        : std::string("send: ") + strerror(errno);
      return false;
    }
    sent += static_cast<size_t>(n);
  }
  return true;
}

namespace {

// Printable preview of a buffer, for diagnosing a stalled exchange.
std::string preview(const Bytes& b, size_t limit = 160) {
  std::string out;
  for (size_t i = 0; i < b.size() && i < limit; ++i) {
    const uint8_t c = b[i];
    out += (c >= 0x20 && c < 0x7f) ? static_cast<char>(c) : '.';
  }
  if (b.size() > limit) out += "...";
  return out;
}

}  // namespace

std::optional<Response> RtspClient::read_response() {
  uint8_t buf[8192];
  for (int guard = 0; guard < 4096; ++guard) {
    size_t consumed = 0;
    if (!read_buffer_.empty()) {
      auto resp = Response::parse(read_buffer_.data(), read_buffer_.size(),
                                  &consumed);
      if (resp) {
        read_buffer_.erase(read_buffer_.begin(),
                           read_buffer_.begin() + consumed);
        return resp;
      }
    }

    const ssize_t n = ::recv(fd_, buf, sizeof(buf), 0);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      last_error_ = n == 0 ? "connection closed by receiver"
                           : std::string("recv: ") + strerror(errno);
      // What is already buffered usually says why nothing parsed: an
      // unsolicited push ahead of the reply, or a partial frame.
      if (!read_buffer_.empty()) {
        last_error_ += " (" + std::to_string(read_buffer_.size()) +
                       " bytes buffered: \"" + preview(read_buffer_) + "\")";
      } else {
        last_error_ += " (nothing received)";
      }
      return std::nullopt;
    }
    RS_TRACE("recv %zd bytes%s", n, channel_ ? " (encrypted)" : "");

    if (channel_) {
      if (!channel_->open(buf, static_cast<size_t>(n), &read_buffer_)) {
        last_error_ = "encrypted record failed to authenticate";
        close();
        return std::nullopt;
      }
    } else {
      read_buffer_.insert(read_buffer_.end(), buf, buf + n);
    }
  }
  last_error_ = "response did not arrive";
  return std::nullopt;
}

void RtspClient::set_client_headers(const std::string& user_agent,
                                    const std::string& dacp_id,
                                    const std::string& active_remote) {
  client_headers_["User-Agent"] = user_agent;
  client_headers_["DACP-ID"] = dacp_id;
  client_headers_["Active-Remote"] = active_remote;
  client_headers_["Client-Instance"] = dacp_id;
}

std::optional<Response> RtspClient::exchange(const Request& req) {
  if (fd_ < 0) {
    last_error_ = "not connected";
    return std::nullopt;
  }
  Request with_headers = req;
  for (const auto& kv : client_headers_) {
    if (!with_headers.headers.count(kv.first) || kv.first == "User-Agent") {
      with_headers.headers[kv.first] = kv.second;
    }
  }
  Bytes wire = with_headers.serialize(cseq_++);
  RS_TRACE("send %s %s (%zu bytes)", with_headers.method.c_str(),
           with_headers.uri.c_str(), wire.size());
  if (channel_) wire = channel_->seal(wire);
  if (!send_all(wire)) return std::nullopt;
  return read_response();
}

std::optional<Response> RtspClient::get_info() {
  Request req;
  req.method = "GET";
  req.uri = "/info";
  req.headers["User-Agent"] = "Resonate/0.1";
  return exchange(req);
}

std::optional<Response> RtspClient::post_tlv(const std::string& path,
                                             const Bytes& tlv) {
  Request req;
  req.method = "POST";
  req.uri = path;
  req.protocol = pairing_.protocol;
  req.headers["Content-Type"] = "application/octet-stream";
  req.headers["User-Agent"] = pairing_.user_agent;
  req.headers["Connection"] = "keep-alive";
  if (pairing_.hkp > 0) {
    req.headers["X-Apple-HKP"] = std::to_string(pairing_.hkp);
  }
  req.body = tlv;

  auto resp = exchange(req);
  if (resp) {
    last_status_ = resp->status;
    last_body_ = resp->body;
  }
  return resp;
}

std::optional<plist::ValuePtr> RtspClient::post_plist(
    const std::string& method, const std::string& uri,
    const plist::ValuePtr& body) {
  Request req;
  req.method = method;
  req.uri = uri;
  req.headers["Content-Type"] = "application/x-apple-binary-plist";
  req.headers["User-Agent"] = "Resonate/0.1";
  if (body) req.body = plist::serialize(body);

  auto resp = exchange(req);
  if (!resp) return std::nullopt;

  last_status_ = resp->status;
  if (!resp->ok()) {
    last_error_ = method + " " + uri + " -> " + std::to_string(resp->status) +
                  " " + resp->reason;
    RS_WARN("%s", last_error_.c_str());
    return std::nullopt;
  }

  if (resp->body.empty()) {
    // A 200 with no body is a valid answer to RECORD and TEARDOWN.
    return plist::Value::dict();
  }

  auto parsed = plist::parse(resp->body);
  if (!parsed) {
    last_error_ = method + " reply was not a binary plist";
    return std::nullopt;
  }
  return *parsed;
}

std::optional<plist::ValuePtr> RtspClient::get_info_plist() {
  auto resp = get_info();
  if (!resp) return std::nullopt;
  last_status_ = resp->status;
  if (!resp->ok() || resp->body.empty()) {
    last_error_ = "GET /info -> " + std::to_string(resp->status);
    return std::nullopt;
  }
  auto parsed = plist::parse(resp->body);
  if (!parsed) {
    last_error_ = "/info reply was not a binary plist";
    return std::nullopt;
  }
  return *parsed;
}

bool RtspClient::record(const std::string& session_uri, uint16_t rtp_seq,
                        uint32_t rtp_time) {
  Request req;
  req.method = "RECORD";
  req.uri = session_uri;
  req.headers["User-Agent"] = "Resonate/0.1";
  // Tells the receiver where the stream starts, so it can line the first
  // packet up against the PTP clock instead of guessing.
  req.headers["Range"] = "npt=0-";
  req.headers["RTP-Info"] = "seq=" + std::to_string(rtp_seq) +
                            ";rtptime=" + std::to_string(rtp_time);

  auto resp = exchange(req);
  if (!resp) return false;
  last_status_ = resp->status;
  if (!resp->ok()) {
    last_error_ = "RECORD -> " + std::to_string(resp->status) + " " + resp->reason;
    return false;
  }
  return true;
}

bool RtspClient::set_rate_anchor(const std::string& session_uri, double rate,
                                 uint32_t rtp_time, uint64_t network_time_ns,
                                 const Bytes& clock_identity) {
  auto body = plist::Value::dict();
  body->set("rate", static_cast<int64_t>(rate));
  body->set("rtpTime", static_cast<int64_t>(rtp_time));
  body->set("networkTimeSecs",
            static_cast<int64_t>(network_time_ns / 1000000000ull));
  // The fractional part is in the same units the receiver uses for PTP.
  body->set("networkTimeFrac",
            static_cast<int64_t>(network_time_ns % 1000000000ull));
  body->set("networkTimeFlags", static_cast<int64_t>(0));
  if (clock_identity.size() == 8) {
    uint64_t id = 0;
    for (uint8_t b : clock_identity) id = id << 8 | b;
    body->set("networkTimeTimelineID", static_cast<int64_t>(id));
  }

  auto reply = post_plist("SETRATEANCHORTIME", session_uri, body);
  return reply.has_value();
}

bool RtspClient::teardown(const std::string& session_uri) {
  Request req;
  req.method = "TEARDOWN";
  req.uri = session_uri;
  req.headers["User-Agent"] = "Resonate/0.1";
  auto resp = exchange(req);
  if (resp) last_status_ = resp->status;
  return resp && resp->ok();
}

bool RtspClient::pair_pin_start() {
  Request req;
  req.method = "POST";
  req.uri = "/pair-pin-start";
  req.protocol = pairing_.protocol;
  req.headers["User-Agent"] = pairing_.user_agent;
  if (pairing_.hkp > 0) {
    req.headers["X-Apple-HKP"] = std::to_string(pairing_.hkp);
  }
  auto resp = exchange(req);
  if (!resp) return false;
  last_status_ = resp->status;
  return resp->ok();
}

ConnectStatus RtspClient::pair_setup(const std::string& device_id,
                                     const std::string& pin) {
  crypto::PairSetup setup(device_id, pin);
  setup.set_transient(pairing_.transient);
  Bytes to_send = setup.start();

  for (int step = 0; step < 6; ++step) {
    // Tracing the raw TLV8 both ways is the only way to tell a policy
    // refusal from a protocol mistake: both surface as the same error code.
    RS_TRACE("-> pair-setup %s", hex(to_send).c_str());
    auto resp = post_tlv("/pair-setup", to_send);
    if (resp) RS_TRACE("<- pair-setup [%d] %s", resp->status,
                       hex(resp->body).c_str());
    if (!resp) return ConnectStatus::kSocketFailed;
    if (!resp->ok()) {
      last_error_ = "pair-setup HTTP " + std::to_string(resp->status);
      if (!resp->body.empty()) {
        last_error_ += " (" + std::to_string(resp->body.size()) +
                       " byte body: " + hex(resp->body) + ")";
      }
      return ConnectStatus::kProtocolError;
    }

    const auto r = setup.handle(resp->body, &to_send);
    if (r == crypto::PairResult::kDone) {
      identity_ = setup.identity();
      if (setup.transient()) {
        // No long-term identity and no pair-verify: the SRP session key
        // already keys the control channel, so switch encryption on here.
        session_keys_ = setup.transient_keys();
        channel_ = std::make_unique<EncryptedChannel>(session_keys_.write_key,
                                                      session_keys_.read_key);
        RS_INFO("transient pairing complete; channel encrypted");
      } else {
        RS_INFO("paired with %s", identity_.accessory_id.c_str());
      }
      return ConnectStatus::kOk;
    }
    if (r == crypto::PairResult::kFailed) {
      last_error_ = setup.error();
      return ConnectStatus::kPairingRequired;
    }
  }
  last_error_ = "pair-setup did not converge";
  return ConnectStatus::kProtocolError;
}

ConnectStatus RtspClient::pair_verify(const crypto::PairingIdentity& identity) {
  if (!identity.complete()) {
    last_error_ = "no stored pairing identity";
    return ConnectStatus::kPairingRequired;
  }

  crypto::PairVerify verify(identity);
  Bytes to_send = verify.start();

  for (int step = 0; step < 4; ++step) {
    auto resp = post_tlv("/pair-verify", to_send);
    if (!resp) return ConnectStatus::kSocketFailed;
    if (!resp->ok()) {
      last_error_ = "pair-verify HTTP " + std::to_string(resp->status);
      return ConnectStatus::kProtocolError;
    }

    const auto r = verify.handle(resp->body, &to_send);
    if (r == crypto::PairResult::kDone) {
      session_keys_ = verify.keys();
      identity_ = identity;
      // Everything after this point on this socket is encrypted.
      channel_ = std::make_unique<EncryptedChannel>(session_keys_.write_key,
                                                    session_keys_.read_key);
      RS_INFO("pair-verify complete; channel encrypted");
      return ConnectStatus::kOk;
    }
    if (r == crypto::PairResult::kFailed) {
      last_error_ = verify.error();
      return ConnectStatus::kPairVerifyFailed;
    }
  }
  last_error_ = "pair-verify did not converge";
  return ConnectStatus::kProtocolError;
}

}  // namespace resonate::rtsp
