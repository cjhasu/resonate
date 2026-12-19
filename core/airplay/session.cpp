#define RS_LOG_TAG "session"

#include "core/airplay/session.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cmath>
#include <cstdio>
#include <thread>

#include "core/airplay/stream_setup.h"
#include "core/util/log.h"

namespace resonate::airplay {
namespace {

// Our address on the interface that reaches the receiver. A connected UDP
// socket makes the kernel pick the route for us without sending anything.
std::string local_address_for(const std::string& host) {
  const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return {};
  sockaddr_in to{};
  to.sin_family = AF_INET;
  to.sin_port = htons(7000);
  if (inet_pton(AF_INET, host.c_str(), &to.sin_addr) != 1) {
    ::close(fd);
    return {};
  }
  std::string out;
  if (::connect(fd, reinterpret_cast<sockaddr*>(&to), sizeof(to)) == 0) {
    sockaddr_in me{};
    socklen_t len = sizeof(me);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&me), &len) == 0) {
      char buf[INET_ADDRSTRLEN] = {};
      if (inet_ntop(AF_INET, &me.sin_addr, buf, sizeof(buf))) out = buf;
    }
  }
  ::close(fd);
  return out;
}

int connect_tcp(const std::string& host, uint16_t port) {
  if (port == 0) return -1;
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
    ::close(fd);
    return -1;
  }
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

// A real RFC 4122 v4 UUID: version nibble 4, variant bits 10xx. A receiver
// that validates this field drops the request without answering.
std::string random_uuid() {
  Bytes b = crypto::random_bytes(16);
  b[6] = static_cast<uint8_t>((b[6] & 0x0F) | 0x40);
  b[8] = static_cast<uint8_t>((b[8] & 0x3F) | 0x80);
  const std::string h = hex(b, false);
  std::string up;
  for (char c : h) up.push_back(static_cast<char>(toupper(c)));
  return up.substr(0, 8) + "-" + up.substr(8, 4) + "-" + up.substr(12, 4) +
         "-" + up.substr(16, 4) + "-" + up.substr(20, 12);
}

uint32_t random_u32() {
  const Bytes r = crypto::random_bytes(4);
  uint32_t v = 0;
  for (int i = 0; i < 4; ++i) v = (v << 8) | r[i];
  return v;
}

}  // namespace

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

  // Identify as a RAOP client on every request. Without these the receiver
  // ignores some requests outright rather than answering with an error.
  {
    std::string dacp = hex(crypto::random_bytes(8), false);
    for (auto& c : dacp) c = static_cast<char>(toupper(c));
    rtsp_.set_client_headers("AirPlay/550.10", dacp,
                             std::to_string(random_u32()));
  }

  // A working sender asks for /info on this connection before it pairs.
  (void)rtsp_.get_info_plist();

  // Transient pairing first: HomePods advertise "pairing not needed" and
  // accept it with a fixed PIN, so there is nothing for the user to type.
  // Receivers that demand a real pairing (Apple TV) fall through to the
  // stored-credential path and then to a PIN.
  {
    rtsp::RtspClient::PairingOptions opts;
    opts.hkp = 4;
    opts.transient = true;
    opts.user_agent = "AirPlay/320.20";
    rtsp_.set_pairing_options(opts);
    if (rtsp_.pair_setup(device_id_, crypto::PairSetup::kTransientPin) ==
        rtsp::ConnectStatus::kOk) {
      set_state(SessionState::kReady);
      return SessionState::kReady;
    }
    RS_INFO("transient pairing refused (%s); trying stored credentials",
            rtsp_.last_error().c_str());
    rtsp_.set_pairing_options(rtsp::RtspClient::PairingOptions{});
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

// The receiver enforces several preconditions and reports a failed one by
// not answering at all -- no error, no close. The ordering below is what it
// requires, and each step is load-bearing:
//
//   1. the timing responder must be ANSWERING before the session SETUP that
//      advertises its port, or the SETUP is never answered;
//   2. the event channel must be connected after the session SETUP, or every
//      later request on that connection is dropped;
//   3. the declared codec must match the bytes we send (ct=1 PCM, bit 11),
//      or the stream is accepted and then discarded;
//   4. the first RTP timestamp must equal the latency we advertise, so the
//      first sync packet reads "buffered up to 0".
bool Session::start_stream() {
  if (state() != SessionState::kReady) {
    set_state(SessionState::kError, "not ready to stream");
    return false;
  }

  std::string host;
  {
    std::lock_guard<std::mutex> lock(mu_);
    host = receiver_.address;
  }
  const std::string local = local_address_for(host);
  if (local.empty()) {
    set_state(SessionState::kError, "no route to the receiver");
    return false;
  }

  streamer_ = std::make_unique<rtp::AudioStreamer>();
  if (!streamer_->bind_local()) {
    set_state(SessionState::kError, streamer_->last_error());
    return false;
  }
  // (1) Live before we advertise the port below.
  if (!streamer_->start_timing_responder()) {
    set_state(SessionState::kError, streamer_->last_error());
    return false;
  }

  session_uri_ = "rtsp://" + local + "/" + std::to_string(random_u32() >> 1);

  SessionSetupRequest session;
  session.identity.device_id = "AA:BB:CC:DD:EE:FF";
  session.identity.mac_address = "AA:BB:CC:DD:EE:FF";
  session.identity.session_uuid = random_uuid();
  session.identity.name = "pyatv";
  session.identity.model = "iPhone14,3";
  session.identity.os_name = "iPhone OS";
  session.identity.os_version = "16.5";
  session.identity.os_build_version = "20F66";
  session.identity.source_version = "690.7.1";
  session.timing = TimingProtocol::kNtp;
  session.timing_port = streamer_->local_timing_port();
  session.include_peer_list = false;

  auto reply = rtsp_.post_plist("SETUP", session_uri_,
                                build_session_setup(session));
  if (!reply) {
    set_state(SessionState::kError,
              "session SETUP unanswered: " + rtsp_.last_error());
    return false;
  }
  const auto sess = parse_session_setup(*reply);
  if (!sess) {
    set_state(SessionState::kError, "session SETUP reply was unusable");
    return false;
  }

  // (2) Without this the receiver drops everything that follows. The port
  // can be named before it is listening, so retry.
  for (int attempt = 0; attempt < 5 && event_fd_ < 0; ++attempt) {
    event_fd_ = connect_tcp(host, sess->event_port);
    if (event_fd_ < 0) {
      std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
  }
  if (event_fd_ < 0) {
    set_state(SessionState::kError, "could not connect the event channel");
    return false;
  }

  // The audio key is not ours to choose: it is the first 32 bytes of the
  // pairing shared secret, raw. Transient pairing yields 64, so clamp.
  const Bytes& secret = rtsp_.session_keys().shared_secret;
  if (secret.size() < 32) {
    set_state(SessionState::kError, "pairing secret too short for an audio key");
    return false;
  }
  const Bytes shk(secret.begin(), secret.begin() + 32);

  // (3) PCM/44100/16/2 is format bit 11 with ct=1. Announcing ALAC here and
  // sending PCM is accepted at SETUP and then silently discarded.
  StreamSetupRequest stream;
  stream.type = StreamType::kRealtimeAudio;
  stream.compression = CompressionType::kPcm;
  stream.audio_format_bit = kAudioFormatPcm44100;
  stream.sample_rate = 44100;
  stream.samples_per_frame = 352;
  stream.control_port = streamer_->local_control_port();
  stream.shared_key = shk;
  stream.stream_connection_id = random_u32();

  auto sreply = rtsp_.post_plist("SETUP", session_uri_,
                                 build_stream_setup(stream));
  if (!sreply) {
    set_state(SessionState::kError, "stream SETUP: " + rtsp_.last_error());
    return false;
  }
  const auto sinfo = parse_stream_setup(*sreply);
  if (!sinfo) {
    set_state(SessionState::kError, "stream SETUP reply was unusable");
    return false;
  }

  rtp::AudioStreamer::Config cfg;
  cfg.receiver_address = host;
  cfg.receiver_data_port = sinfo->data_port;
  cfg.receiver_control_port = sinfo->control_port;
  cfg.local_address = local;
  cfg.sample_rate = 44100;
  cfg.channels = 2;
  cfg.frames_per_packet = 352;
  cfg.raw_pcm = true;          // (3) matches ct=1
  cfg.use_ptp = false;         // NTP: no privileged ports, works on Android
  cfg.keys.cipher = rtp::StreamCipher::kChaCha20Poly1305;
  cfg.keys.key = shk;
  if (!streamer_->start(cfg)) {
    set_state(SessionState::kError, streamer_->last_error());
    return false;
  }

  // (4) start() anchors the first timestamp at the advertised latency.
  const uint32_t start_rtp = streamer_->start_timestamp();
  const uint16_t start_seq = streamer_->start_sequence();
  const std::string rtp_info = "seq=" + std::to_string(start_seq) +
                               ";rtptime=" + std::to_string(start_rtp);

  set_volume_db(percent_to_db(80));

  {
    rtsp::Request prog;
    prog.method = "SET_PARAMETER";
    prog.uri = session_uri_;
    prog.headers["Content-Type"] = "text/parameters";
    const std::string body = "progress: " + std::to_string(start_rtp) + "/" +
                             std::to_string(start_rtp) + "/" +
                             std::to_string(start_rtp + 44100u * 60u);
    prog.body.assign(body.begin(), body.end());
    (void)rtsp_.exchange(prog);
  }

  if (!rtsp_.record(session_uri_, start_seq, start_rtp)) {
    set_state(SessionState::kError, "RECORD: " + rtsp_.last_error());
    return false;
  }

  {
    rtsp::Request fb;
    fb.method = "POST";
    fb.uri = "/feedback";
    (void)rtsp_.exchange(fb);
  }

  {
    rtsp::Request fl;
    fl.method = "FLUSH";
    fl.uri = session_uri_;
    fl.headers["Range"] = "npt=0-";
    fl.headers["Session"] = "0";
    fl.headers["RTP-Info"] = rtp_info;
    (void)rtsp_.exchange(fl);
  }

  // Release the pacing thread. start() deliberately holds it: anything sent
  // before RECORD is discarded by the receiver AND drains our buffer, so
  // playback would open on an underrun. Without this call the thread stays
  // parked forever and not one RTP packet is ever sent -- the session
  // negotiates perfectly and the speaker sits in silence.
  streamer_->begin_playback();
  set_state(SessionState::kStreaming);
  return true;
}

void Session::stop_stream() {
  if (streamer_) {
    streamer_->stop();
    streamer_.reset();
  }
  if (event_fd_ >= 0) {
    ::close(event_fd_);
    event_fd_ = -1;
  }
  if (!session_uri_.empty() && rtsp_.connected()) {
    // Leaving the session open costs the receiver a slot; it holds only a
    // few and starts refusing new ones once they are used up.
    rtsp_.teardown(session_uri_);
  }
  session_uri_.clear();
  if (state() == SessionState::kStreaming) {
    ring_->clear();
    set_state(SessionState::kReady);
  }
}

void Session::set_audio_profile(int profile) {
  eq_.set_profile(static_cast<audio::Equalizer::Profile>(profile));
}

int Session::audio_profile() const {
  return static_cast<int>(eq_.profile());
}

size_t Session::push_audio(const int16_t* samples, size_t frames) {
  // Straight into the streamer's own queue. Session used to own a ring
  // buffer here, left from when start_stream() was a stub: push_audio filled
  // it and nothing ever drained it, so every frame Android pushed was
  // written into a buffer with no reader.
  if (!streamer_) return 0;
  if (eq_.profile() == audio::Equalizer::Profile::kFlat) {
    return streamer_->push(samples, frames);
  }
  // Filter a copy: the caller's buffer belongs to the feeder, and on Android
  // it is memory borrowed from a Kotlin ShortArray that we must not modify.
  scratch_.assign(samples, samples + frames * 2);
  eq_.process(scratch_.data(), frames);
  return streamer_->push(scratch_.data(), frames);
}

std::string Session::stats_line() const {
  std::string out;
  auto add = [&out](const char* key, uint64_t v) {
    out += key;
    out += '=';
    out += std::to_string(v);
    out += ';';
  };
  auto add_s = [&out](const char* key, const std::string& v) {
    out += key;
    out += '=';
    out += v;
    out += ';';
  };

  add_s("state", to_string(state()));
  {
    std::lock_guard<std::mutex> lock(mu_);
    add_s("receiver", receiver_.instance_name);
    add_s("address", receiver_.address);
    add("port", receiver_.port);
    add_s("model", receiver_.model);
  }

  if (!streamer_) {
    add_s("transport", "idle");
    return out;
  }

  add_s("transport", "realtime-udp");
  add_s("codec", "PCM 44100/16/2");
  add_s("profile", audio::Equalizer::name(eq_.profile()));
  add("frames_per_packet", 352);
  add("latency_frames", 66150);
  add("timing_port", streamer_->local_timing_port());
  add("control_port", streamer_->local_control_port());
  add("data_port", streamer_->local_data_port());
  add("packets_sent", streamer_->packets_sent());
  add("sync_packets", streamer_->sync_packets_sent());
  add("timing_replies", streamer_->timing_replies());
  add("control_rx", streamer_->control_packets_received());
  add("underruns", streamer_->underruns());
  add_s("control_activity", streamer_->control_activity());
  return out;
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
  // The real session URI. "rtsp://<addr>/stream" was invented and a
  // receiver answers SET_PARAMETER only for a session it knows.
  req.uri = session_uri_.empty()
                ? ("rtsp://" + receiver_.address + "/stream")
                : session_uri_;
  req.headers["Content-Type"] = "text/parameters";
  const std::string body = "volume: " + std::to_string(db) + "\r\n";
  req.body.assign(body.begin(), body.end());
  auto resp = rtsp_.exchange(req);
  return resp && resp->ok();
}

}  // namespace resonate::airplay
