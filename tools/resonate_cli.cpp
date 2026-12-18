// Desktop harness: browse for AirPlay receivers and print what the sender
// would see. Useful for checking a HomePod is reachable and what it
// advertises before involving a phone.
//
//   build/tools/resonate_cli discover [seconds]
//   build/tools/resonate_cli info <address> [port]
#include <cmath>
#include <cstdio>
#include <cstring>
#include <algorithm>
#include <fcntl.h>

#include <atomic>
#include <memory>
#include <iterator>
#include <csignal>
#include <type_traits>
#include <thread>
#include <vector>
#include <cstdlib>
#include <cstring>
#include <string>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "core/airplay/crypto/pairing.h"
#include "core/airplay/crypto/srp.h"
#include "core/airplay/dnssd/mdns_browser.h"
#include "core/airplay/rtp/audio_streamer.h"
#include "core/airplay/rtp/buffered_sender.h"
#include "core/airplay/session.h"
#include "core/airplay/stream_setup.h"
#include "core/audio/alac_encoder.h"
#include "core/airplay/rtsp/plist.h"
#include "core/airplay/rtsp/rtsp_client.h"
#include "core/util/log.h"

using namespace resonate;

namespace {

// Names the phase the run is in, so a watchdog can say where it stopped.
static std::atomic<const char*> g_phase{"startup"};
static void set_phase(const char* p) { g_phase.store(p); }

// Prints where we were and exits, rather than hanging indefinitely.
static void start_watchdog(int seconds) {
  std::thread([seconds] {
    std::this_thread::sleep_for(std::chrono::seconds(seconds));
    fprintf(stderr, "\nWATCHDOG: still in phase \"%s\" after %ds; exiting\n",
            g_phase.load(), seconds);
    fflush(stderr);
    _exit(2);
  }).detach();
}


int discover(int seconds) {
  printf("browsing for %d seconds...\n\n", seconds);
  auto found = dnssd::MdnsBrowser::browse_once(std::chrono::seconds(seconds));
  if (found.empty()) {
    printf("no receivers found.\n");
    printf("  - is this machine on the same subnet and VLAN as the speaker?\n");
    printf("  - some networks block multicast between wired and wireless.\n");
    return 1;
  }
  for (const auto& r : found) {
    printf("%s\n", r.describe().c_str());
    for (const auto& kv : r.txt) {
      printf("    %-14s %s\n", kv.first.c_str(), kv.second.c_str());
    }
    printf("\n");
  }
  return 0;
}

int info(const std::string& host, uint16_t port) {
  rtsp::RtspClient client;
  if (!client.connect(host, port)) {
    printf("connect failed: %s\n", client.last_error().c_str());
    return 1;
  }
  auto resp = client.get_info();
  if (!resp) {
    printf("GET /info failed: %s\n", client.last_error().c_str());
    return 1;
  }
  printf("HTTP %d %s, %zu bytes\n", resp->status, resp->reason.c_str(),
         resp->body.size());
  if (auto pl = plist::parse(resp->body)) {
    printf("%s\n", plist::describe(*pl).c_str());
  } else {
    printf("(body is not a binary plist)\n");
  }
  return 0;
}

// Our address on the interface that reaches `peer`. The receiver needs it
// for the PTP peer list; connecting a UDP socket is the cheapest way to ask
// the routing table without sending anything.
std::string local_address_for(const std::string& peer) {
  int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return {};
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(7000);
  inet_pton(AF_INET, peer.c_str(), &addr.sin_addr);

  std::string out;
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
    sockaddr_in local{};
    socklen_t len = sizeof(local);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&local), &len) == 0) {
      char buf[INET_ADDRSTRLEN] = {0};
      inet_ntop(AF_INET, &local.sin_addr, buf, sizeof(buf));
      out = buf;
    }
  }
  ::close(fd);
  return out;
}

// Opens and holds a TCP connection to the receiver's event port. Several
// receivers hand out an eventPort in the session SETUP reply and then will
// not answer RECORD until the sender has connected to it. We never need to
// send anything: holding the socket open is the signal.
int connect_event_channel(const std::string& host, uint16_t port) {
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

// We have never read this channel. A capture of a real session shows the
// receiver sending 89 messages on it, and a working sender must answer the
// receiver's POST /command or the session is torn down. Anything arriving
// here when our audio is refused is the receiver telling us why.
// The receiver drives this channel: it POSTs /command and /feedback to us
// and expects a reply. A working sender answers with a minimal 200 OK; left
// unanswered the session is torn down. The record counters must live as
// long as the connection, so this holds them.
struct EventChannel {
  int fd = -1;
  std::unique_ptr<rtsp::EncryptedChannel> crypto;
  Bytes plain;          // decrypted bytes not yet parsed
  int requests = 0;
  int answered = 0;

  void attach(int socket, const Bytes& shared_secret) {
    fd = socket;
    if (fd < 0 || shared_secret.empty()) return;
    const int fl = ::fcntl(fd, F_GETFL, 0);
    ::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    const auto keys = crypto::derive_event_keys(shared_secret);
    crypto = std::make_unique<rtsp::EncryptedChannel>(keys.write_key,
                                                      keys.read_key);
  }

  // Reads whatever is waiting, answers every complete request, and reports
  // how many it handled.
  int pump(const char* when, bool verbose) {
    if (fd < 0 || !crypto) return 0;

    Bytes raw;
    uint8_t buf[4096];
    for (;;) {
      const ssize_t n = ::recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
      if (n <= 0) break;
      raw.insert(raw.end(), buf, buf + n);
      if (raw.size() > 65536) break;
    }
    if (raw.empty()) return 0;

    if (!crypto->open(raw.data(), raw.size(), &plain)) {
      printf("  [event @ %s] %zu bytes that failed to authenticate\n", when,
             raw.size());
      return 0;
    }

    int handled = 0;
    for (;;) {
      const std::string text(plain.begin(), plain.end());
      const size_t head = text.find("\r\n\r\n");
      if (head == std::string::npos) break;

      size_t body_len = 0;
      const std::string headers = text.substr(0, head);
      const size_t cl = headers.find("Content-Length:");
      if (cl != std::string::npos) {
        body_len = static_cast<size_t>(atol(headers.c_str() + cl + 15));
      }
      const size_t total = head + 4 + body_len;
      if (plain.size() < total) break;  // body still arriving

      std::string cseq = "0";
      const size_t cs = headers.find("CSeq:");
      if (cs != std::string::npos) {
        size_t b = cs + 5;
        while (b < headers.size() && headers[b] == ' ') ++b;
        size_t e = headers.find('\r', b);
        cseq = headers.substr(b, (e == std::string::npos ? headers.size() : e) - b);
      }
      const std::string line = headers.substr(0, headers.find('\r'));
      ++requests;
      if (verbose) {
        printf("  [event @ %s] %s (CSeq %s, body %zu B)\n", when, line.c_str(),
               cseq.c_str(), body_len);
        if (body_len > 0) {
          const uint8_t* body_ptr = plain.data() + head + 4;
          if (auto pl = plist::parse(body_ptr, body_len)) {
            if (auto t = (*pl)->get("type"); t && t->type() == plist::Type::kString) {
              printf("    type=%s", t->as_string().c_str());
            }
            if (auto val = (*pl)->get("value"); val && val->type() == plist::Type::kDict) {
              if (auto sf = val->get("statusFlags"); sf && sf->type() == plist::Type::kInt) {
                printf(" statusFlags=0x%llx",
                       static_cast<unsigned long long>(sf->as_int()));
              }
              if (auto v = val->get("volume"); v && v->type() == plist::Type::kReal) {
                printf(" volume=%.2f", v->as_real());
              }
              if (auto nm = val->get("name"); nm && nm->type() == plist::Type::kString) {
                printf(" name=\"%s\"", nm->as_string().c_str());
              }
            }
            printf("\n");
          }
        }
      }

      // Minimal acknowledgement, sealed with the event write key.
      const std::string reply =
          "RTSP/1.0 200 OK\r\nCSeq: " + cseq + "\r\nServer: AirTunes/860.7.1\r\n\r\n";
      const Bytes sealed = crypto->seal(Bytes(reply.begin(), reply.end()));
      size_t sent = 0;
      while (sent < sealed.size()) {
        const ssize_t w = ::send(fd, sealed.data() + sent, sealed.size() - sent,
                                 MSG_NOSIGNAL);
        if (w <= 0) break;
        sent += static_cast<size_t>(w);
      }
      if (sent == sealed.size()) ++answered;

      plain.erase(plain.begin(), plain.begin() + total);
      ++handled;
    }
    return handled;
  }
};

std::string random_uuid() {
  Bytes b = crypto::random_bytes(16);
  // A real RFC 4122 version-4 UUID: version nibble 4, variant bits 10xx.
  // Thirty-two random hex digits are not a UUID, and a receiver that
  // validates the field drops the request without answering.
  b[6] = static_cast<uint8_t>((b[6] & 0x0F) | 0x40);
  b[8] = static_cast<uint8_t>((b[8] & 0x3F) | 0x80);
  const std::string h = hex(b, false);
  std::string up;
  for (char c : h) up.push_back(static_cast<char>(toupper(c)));
  return up.substr(0, 8) + "-" + up.substr(8, 4) + "-" + up.substr(12, 4) +
         "-" + up.substr(16, 4) + "-" + up.substr(20, 12);
}

// Walks the realtime formats the receiver advertises and reports which one
// it will actually accept. The published index->codec tables disagree with
// each other, so asking the device is more reliable than trusting any of them.
int probe(const std::string& host, uint16_t port,
          const std::string& pin) {
  rtsp::RtspClient client;
  if (!client.connect(host, port)) {
    printf("connect failed: %s\n", client.last_error().c_str());
    return 1;
  }

  auto info = client.get_info_plist();
  if (!info) {
    printf("GET /info failed: %s\n", client.last_error().c_str());
    return 1;
  }
  auto caps = airplay::parse_info(*info);
  if (!caps) {
    printf("could not read capabilities from /info\n");
    return 1;
  }

  printf("\n%s (%s)\n", caps->name.c_str(), caps->model.c_str());
  printf("  initial volume : %.1f dB\n", caps->initial_volume);
  printf("  realtime fmts  :");
  for (int b : caps->realtime_formats) printf(" %d", b);
  printf("\n  buffered fmts  :");
  for (int b : caps->buffered_formats) printf(" %d", b);
  printf("  (%zu, %s)\n", caps->buffered_formats.size(),
         caps->used_extended_list ? "extended list" : "mask");

  if (caps->realtime_formats.empty()) {
    printf("  (no realtime formats; will try the buffered path instead)\n");
  }

  // Pairing. A receiver that refuses the first message does so with a bare
  // HTTP 400, which says nothing about why, and the request shape it wants
  // is not advertised anywhere. So walk the plausible shapes and report
  // which one it answers. Each attempt needs a fresh connection, because a
  // 400 can leave the receiver's side of the session unusable.
  const std::string device_id = "resonate-cli";

  struct Variant {
    const char* label;
    int hkp;
    const char* protocol;
    bool transient;
    bool pin_start;
  };

  // With a PIN supplied, the receiver is showing a code: that is the
  // displayed-PIN flow, which is a full pairing, not a transient one.
  // Without a PIN, fall back to the fixed transient secret that screenless
  // receivers accept.
  const bool displayed_pin = !pin.empty();
  const std::string secret =
      displayed_pin ? pin : std::string(crypto::PairSetup::kTransientPin);

  const Variant with_pin[] = {
      {"displayed PIN, HKP 4, RTSP/1.0", 4, "RTSP/1.0", false, true},
      {"displayed PIN, HKP 4, HTTP/1.1", 4, "HTTP/1.1", false, true},
  };
  const Variant transient_variants[] = {
      {"transient 3939, HKP 4, RTSP/1.0", 4, "RTSP/1.0", true, false},
      {"transient 3939, HKP 4, HTTP/1.1", 4, "HTTP/1.1", true, false},
  };

  const Variant* variants = displayed_pin ? with_pin : transient_variants;
  const size_t variant_count = displayed_pin ? 2 : 2;

  printf("\npairing (%s):\n",
         displayed_pin ? "using the PIN you supplied" : "no PIN given");
  bool paired = false;
  for (size_t i = 0; i < variant_count; ++i) {
    const Variant& v = variants[i];
    client.close();
    if (!client.connect(host, port)) {
      printf("  %-28s reconnect failed\n", v.label);
      continue;
    }

    rtsp::RtspClient::PairingOptions opts;
    opts.hkp = v.hkp;
    opts.protocol = v.protocol;
    opts.transient = v.transient;
    client.set_pairing_options(opts);

    printf("  %-32s ", v.label);
    fflush(stdout);

    // Triggers the on-screen code on receivers that have a screen.
    if (v.pin_start) client.pair_pin_start();

    const auto st = client.pair_setup(device_id, secret);
    if (st == rtsp::ConnectStatus::kOk) {
      printf("PAIRED%s\n", v.transient ? " (transient)" : "");
      paired = true;
      if (v.transient) printf("  channel encrypted from the SRP session key\n");
      break;
    }
    printf("%s\n      %s\n", rtsp::to_string(st), client.last_error().c_str());

    // Receivers rate-limit failed pairings. Each further attempt extends
    // the lockout, so stop at the first sign of it rather than making the
    // situation worse.
    if (client.last_error().find("backoff") != std::string::npos) {
      printf("\n  receiver is rate-limiting. Stopping so the lockout does\n"
             "  not grow. Wait for the delay above (or a few minutes) and\n"
             "  try again.\n");
      return 1;
    }
  }

  if (!paired) {
    printf("\nno pairing shape was accepted.\n");
    if (!displayed_pin) {
      printf("\nIf the receiver has a screen, it may be showing a code now.\n"
             "Pass it:  resonate_cli probe %s %u <code>\n",
             host.c_str(), port);
    }
    return 1;
  }

  if (!client.encrypted()) {
    printf("\npair-verify... ");
    fflush(stdout);
    const auto vst = client.pair_verify(client.identity());
    if (vst != rtsp::ConnectStatus::kOk) {
      printf("failed (%s)\n  %s\n", rtsp::to_string(vst),
             client.last_error().c_str());
      return 1;
    }
    printf("ok, channel encrypted\n");
  }

  // SETUP #1: session.
  airplay::SessionSetupRequest session;
  session.identity.device_id = "02:00:00:00:00:01";
  session.identity.session_uuid = random_uuid();
  session.identity.mac_address = "02:00:00:00:00:01";
  session.peer_addresses.push_back(host);
  session.timing = airplay::TimingProtocol::kPtp;
  const std::string local = local_address_for(host);
  if (!local.empty()) session.local_addresses.push_back(local);
  printf("local address  : %s\n", local.c_str());

  const std::string session_uri = "rtsp://" + local + "/" +
                                  session.identity.session_uuid;

  printf("\nSETUP (session)... ");
  fflush(stdout);
  auto reply = client.post_plist("SETUP", session_uri,
                                 airplay::build_session_setup(session));
  if (!reply) {
    printf("failed\n  %s\n", client.last_error().c_str());
    return 1;
  }
  auto sess = airplay::parse_session_setup(*reply);
  if (!sess) {
    printf("reply unusable:\n%s\n", plist::describe(*reply).c_str());
    return 1;
  }
  printf("ok  eventPort=%u timingPort=%u\n", sess->event_port,
         sess->timing_port);
  if (sess->timing_peer_addresses.empty()) {
    printf("  receiver returned no timing peer addresses\n");
  } else {
    printf("  receiver timing peers:");
    for (const auto& a : sess->timing_peer_addresses) printf(" %s", a.c_str());
    printf("\n");
  }

  const int event_fd = connect_event_channel(host, sess->event_port);
  printf("event channel... %s\n",
         event_fd >= 0 ? "connected" : "could not connect");
  EventChannel events;
  events.attach(event_fd, client.session_keys().shared_secret);
  events.pump("after connect", true);

  // SETUP #2. Prefer the realtime path the RTP sender implements; fall
  // back to buffered on receivers that only offer that.
  const bool realtime = !caps->realtime_formats.empty();
  const auto& candidates =
      realtime ? caps->realtime_formats : caps->buffered_formats;
  const auto stream_type = realtime ? airplay::StreamType::kRealtimeAudio
                                    : airplay::StreamType::kBufferedAudio;

  printf("\ntrying each %s format:\n", airplay::to_string(stream_type));
  int accepted = -1;
  for (int bit : candidates) {
    if (!airplay::audio_format_mask(bit)) {
      printf("  bit %-3d skipped: no 64-bit mask representation\n", bit);
      continue;
    }
    airplay::StreamSetupRequest stream;
    stream.type = stream_type;
    stream.compression = airplay::CompressionType::kAlac;
    stream.audio_format_bit = bit;
    stream.shared_key = crypto::random_bytes(32);
    stream.shared_iv = crypto::random_bytes(16);

    printf("  bit %-3d (mask 0x%llx) ... ", bit,
           static_cast<unsigned long long>(1ull << bit));
    fflush(stdout);

    auto r = client.post_plist("SETUP", session_uri,
                               airplay::build_stream_setup(stream));
    if (!r) {
      printf("rejected  [%d] %s\n", client.last_status(),
             client.last_error().c_str());
      continue;
    }
    auto parsed = airplay::parse_stream_setup(*r);
    if (!parsed) {
      printf("accepted but reply unusable\n%s\n",
             plist::describe(*r).c_str());
      continue;
    }
    printf("ACCEPTED  dataPort=%u controlPort=%u streamID=%lld\n",
           parsed->data_port, parsed->control_port,
           static_cast<long long>(parsed->stream_id));
    if (accepted < 0) accepted = bit;
    client.teardown(session_uri);
    break;
  }

  if (accepted < 0) {
    printf("\nno %s format was accepted.\n", airplay::to_string(stream_type));
    return 1;
  }
  printf("\nuse %s format bit %d with ct=2 (ALAC).\n",
         airplay::to_string(stream_type), accepted);
  return 0;
}

// Emits the client-side SRP values for pinned inputs, so an independent
// implementation can be asked whether we compute the same thing. Our own
// reference server shares our conventions and cannot catch a shared
// misunderstanding; a third-party library can.
int srp_vector(const std::string& pin, const std::string& salt_hex,
               const std::string& b_hex, const std::string& a_hex) {
  crypto::SrpClient client;
  client.begin(crypto::SrpClient::kDefaultUsername, pin, from_hex(a_hex));
  printf("A  = %s\n", hex(client.public_a(), false).c_str());

  if (!client.set_server(from_hex(salt_hex), from_hex(b_hex))) {
    printf("set_server rejected the inputs\n");
    return 1;
  }
  printf("K  = %s\n", hex(client.session_key(), false).c_str());
  printf("M1 = %s\n", hex(client.proof_m1(), false).c_str());
  return 0;
}

// Reads a 16-bit PCM WAV. Deliberately minimal: enough to play a file you
// already have, not a general WAV parser.
bool read_wav(const std::string& path, std::vector<int16_t>* pcm,
              uint32_t* sample_rate, uint8_t* channels) {
  FILE* f = fopen(path.c_str(), "rb");
  if (!f) return false;

  uint8_t header[44];
  if (fread(header, 1, sizeof(header), f) != sizeof(header)) {
    fclose(f);
    return false;
  }
  if (memcmp(header, "RIFF", 4) != 0 || memcmp(header + 8, "WAVE", 4) != 0) {
    fclose(f);
    return false;
  }
  *channels = header[22];
  *sample_rate = static_cast<uint32_t>(header[24]) |
                 static_cast<uint32_t>(header[25]) << 8 |
                 static_cast<uint32_t>(header[26]) << 16 |
                 static_cast<uint32_t>(header[27]) << 24;
  const uint16_t bits = static_cast<uint16_t>(header[34] | header[35] << 8);
  if (bits != 16) {
    fclose(f);
    return false;
  }

  int16_t buf[4096];
  size_t n;
  while ((n = fread(buf, sizeof(int16_t), 4096, f)) > 0) {
    pcm->insert(pcm->end(), buf, buf + n);
  }
  fclose(f);
  return !pcm->empty();
}

void generate_tone(std::vector<int16_t>* pcm, uint32_t rate, int seconds) {
  // Two tones an octave apart, alternating each second, with a short fade
  // at each edge so a dropped packet is audible as a click rather than
  // hiding inside a continuous sine.
  for (int i = 0; i < static_cast<int>(rate) * seconds; ++i) {
    const double t = static_cast<double>(i) / rate;
    const double freq = (static_cast<int>(t) % 2) ? 880.0 : 440.0;
    const double env = 0.3 * (1.0 - 0.9 * (t - static_cast<int>(t)));
    const auto v = static_cast<int16_t>(32767 * env * sin(2 * M_PI * freq * t));
    pcm->push_back(v);
    pcm->push_back(v);
  }
}


// pyatv opens TWO connections to this receiver: a remote-control session
// first, then the audio session. The remote-control one is a session SETUP
// with isRemoteControlOnly and timingProtocol "None", a RECORD, and a
// stream SETUP of type 130 / controlType 2. We have never created one, and
// it is the last structural difference between our connection and one whose
// NTP audio session the receiver answers. Returns the client, which must
// stay alive for as long as the audio session does.
std::unique_ptr<rtsp::RtspClient> establish_remote_control(
    const std::string& host, const std::string& local) {
  auto client = std::make_unique<rtsp::RtspClient>();
  if (!client->connect(host, 7000)) {
    printf("remote control: connect failed: %s\n", client->last_error().c_str());
    return nullptr;
  }

  {
    const std::string dacp = hex(crypto::random_bytes(8), false);
    std::string dacp_up;
    for (char c : dacp) dacp_up.push_back(static_cast<char>(toupper(c)));
    uint32_t active = 0;
    const Bytes r = crypto::random_bytes(4);
    for (int k = 0; k < 4; ++k) active = (active << 8) | r[k];
    client->set_client_headers("AirPlay/550.10", dacp_up,
                               std::to_string(active));
  }

  rtsp::RtspClient::PairingOptions opts;
  opts.hkp = 4;
  opts.transient = true;
  opts.user_agent = "AirPlay/320.20";
  client->set_pairing_options(opts);
  if (client->pair_setup("resonate-cli", crypto::PairSetup::kTransientPin) !=
      rtsp::ConnectStatus::kOk) {
    printf("remote control: pairing failed: %s\n", client->last_error().c_str());
    return nullptr;
  }

  // pyatv's pairing POSTs carry no CSeq, so on this connection the session
  // SETUP is CSeq 0, RECORD is 1 and the stream SETUP is 2. Ours counts the
  // pairing exchanges, which put the SETUP at 3 -- the receiver answered it
  // but then stopped answering RECORD.
  client->reset_cseq(0);

  uint32_t session_num = 0;
  {
    const Bytes r = crypto::random_bytes(4);
    for (int i = 0; i < 4; ++i) session_num = (session_num << 8) | r[i];
    session_num &= 0x7FFFFFFF;
  }
  const std::string uri =
      "rtsp://" + local + "/" + std::to_string(session_num);

  // Session SETUP: eleven fields, no timing port, timingProtocol "None".
  auto root = plist::Value::dict();
  root->set("deviceID", "FF:70:79:61:74:76");
  root->set("isRemoteControlOnly", true);
  root->set("macAddress", "02:70:79:61:74:76");
  root->set("model", "iPhone14,3");
  root->set("name", "pyatv");
  root->set("osBuildVersion", "20F66");
  root->set("osName", "iPhone OS");
  root->set("osVersion", "16.5");
  root->set("sessionUUID", random_uuid().c_str());
  root->set("sourceVersion", "690.7.1");
  root->set("timingProtocol", "None");

  printf("remote control: SETUP session... ");
  fflush(stdout);
  auto reply = client->post_plist("SETUP", uri, root);
  if (!reply) {
    printf("failed: %s\n", client->last_error().c_str());
    return nullptr;
  }
  const auto parsed = airplay::parse_session_setup(*reply);
  printf("ok eventPort=%u\n", parsed ? parsed->event_port : 0);

  // The receiver will not answer anything further on this connection until
  // the event channel it just named is connected. On the audio connection we
  // do this and every subsequent request is answered; here we did not, and
  // RECORD went unanswered. pyatv connects it with retries because the
  // receiver can name the port before it is listening.
  int rc_event_fd = -1;
  if (parsed && parsed->event_port) {
    for (int attempt = 0; attempt < 5 && rc_event_fd < 0; ++attempt) {
      rc_event_fd = connect_event_channel(host, parsed->event_port);
      if (rc_event_fd < 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
      }
    }
  }
  printf("remote control: event channel... %s\n",
         rc_event_fd >= 0 ? "connected" : "could not connect");

  printf("remote control: RECORD... ");
  fflush(stdout);
  {
    rtsp::Request rec;
    rec.method = "RECORD";
    rec.uri = uri;
    auto rr = client->exchange(rec);
    printf("%s\n", rr && rr->ok() ? "ok" : "no answer");
  }

  // Stream SETUP: the remote-control channel itself.
  auto stream = plist::Value::dict();
  stream->set("channelID", random_uuid().c_str());
  // pyatv sends a fixed client-type identifier here.
  stream->set("clientTypeUUID", "1910A70F-DBC0-4242-AF95-115DB30604E1");
  stream->set("clientUUID", random_uuid().c_str());
  stream->set("controlType", static_cast<int64_t>(2));
  uint64_t seed = 0;
  {
    const Bytes r = crypto::random_bytes(8);
    for (int i = 0; i < 8; ++i) seed = (seed << 8) | r[i];
    seed >>= 1;  // keep it positive as a signed integer
  }
  stream->set("seed", static_cast<int64_t>(seed));
  stream->set("type", static_cast<int64_t>(130));
  stream->set("wantsDedicatedSocket", true);
  auto streams = plist::Value::array();
  streams->push(stream);
  auto sroot = plist::Value::dict();
  sroot->set("streams", streams);

  printf("remote control: SETUP stream (type 130)... ");
  fflush(stdout);
  auto sreply = client->post_plist("SETUP", uri, sroot);
  printf("%s\n", sreply ? "ok" : client->last_error().c_str());
  return client;
}

int play(const std::string& host, uint16_t port, const std::string& wav,
         int timing_mode,
         int format_bit) {
  std::vector<int16_t> pcm;
  uint32_t rate = 44100;
  uint8_t channels = 2;

  if (wav.empty()) {
    generate_tone(&pcm, rate, 10);
    printf("source: generated tone, 10s\n");
  } else if (!read_wav(wav, &pcm, &rate, &channels)) {
    printf("could not read %s (needs 16-bit PCM WAV)\n", wav.c_str());
    return 1;
  } else {
    printf("source: %s, %u Hz, %u ch, %.1fs\n", wav.c_str(), rate, channels,
           static_cast<double>(pcm.size()) / channels / rate);
  }

  if (rate != 44100 || channels != 2) {
    printf("only 44100 Hz stereo is supported for now\n");
    return 1;
  }

  // Bind first: SETUP has to advertise the ports the receiver will use.
  rtp::AudioStreamer streamer;
  if (!streamer.bind_local()) {
    printf("could not bind local ports: %s\n", streamer.last_error().c_str());
    return 1;
  }

  // In NTP mode, do not touch 319/320 at all. A sender that plays to this
  // HomePod runs no PTP whatsoever -- its capture contains nothing on those
  // ports -- and announcing ourselves as a PTP peer while asking for NTP
  // timing is a contradiction the receiver may simply refuse to answer.
  // Ports 319/320 are privileged.
  const std::string iface = local_address_for(host);
  // The exact identity pyatv presents. 02:... is a valid locally-administered
  // MAC, but it is the last value that still differs from the one sender we
  // have watched this HomePod answer.
  const std::string device_mac = "AA:BB:CC:DD:EE:FF";
  const bool want_ptp = (timing_mode != 1);
  const bool ptp = want_ptp && streamer.bind_ptp(iface, device_mac);
  if (!want_ptp) printf("PTP: not started (NTP mode)\n");
  if (!ptp) {
    printf("\nPTP unavailable: %s\n", streamer.last_error().c_str());
    printf("Continuing without it, but the receiver will probably stay\n"
           "silent: it schedules playback against the PTP clock.\n\n");
  }

  rtsp::RtspClient client;
  if (!client.connect(host, port)) {
    printf("connect failed: %s\n", client.last_error().c_str());
    return 1;
  }

  rtsp::RtspClient::PairingOptions opts;
  opts.hkp = 4;
  opts.protocol = "RTSP/1.0";
  opts.transient = true;
  client.set_pairing_options(opts);

  set_phase("pairing");
  {
    const std::string dacp = hex(crypto::random_bytes(8), false);
    std::string dacp_up;
    for (char c : dacp) dacp_up.push_back(static_cast<char>(toupper(c)));
    uint32_t active = 0;
    const Bytes r = crypto::random_bytes(4);
    for (int i = 0; i < 4; ++i) active = (active << 8) | r[i];
    client.set_client_headers("AirPlay/550.10", dacp_up,
                              std::to_string(active));
  }
  // A working sender asks for /info on this connection before it pairs.
  {
    printf("GET /info... ");
    fflush(stdout);
    auto probe_info = client.get_info_plist();
    printf("%s\n", probe_info ? "ok" : client.last_error().c_str());
  }
  printf("pairing... ");
  fflush(stdout);
  if (client.pair_setup("resonate-cli", crypto::PairSetup::kTransientPin) !=
      rtsp::ConnectStatus::kOk) {
    printf("failed: %s\n", client.last_error().c_str());
    return 1;
  }
  printf("ok\n");

  const std::string local = iface;
  // A real sender uses a numeric session id here, not a UUID.
  uint32_t session_num = 0;
  {
    const Bytes r = crypto::random_bytes(4);
    for (int i = 0; i < 4; ++i) session_num = (session_num << 8) | r[i];
    session_num &= 0x7FFFFFFF;
  }
  const std::string uri =
      "rtsp://" + local + "/" + std::to_string(session_num);

  airplay::SessionSetupRequest session;
  session.identity.device_id = device_mac;
  session.identity.session_uuid = random_uuid();
  session.identity.mac_address = device_mac;
  const bool use_ntp = (timing_mode == 1);  // 2 = PTP session, NTP sync clock
  // Make the session SETUP the second RTSP request, as a working sender's is.
  if (use_ntp) client.reset_cseq(1);
  if (use_ntp) {
    // Answer timing probes before we advertise the port in the SETUP.
    if (!streamer.start_timing_responder()) {
      printf("could not start the timing responder: %s\n",
             streamer.last_error().c_str());
    }
  }
  std::unique_ptr<rtsp::RtspClient> rc;
  if (use_ntp) {
    rc = establish_remote_control(host, local);
    printf("remote control session: %s\n", rc ? "up" : "unavailable");
  }
  if (use_ntp) {
    // Our PTP never synchronises with this receiver -- it elects itself
    // master, we see no delay requests, and the resulting offset is ~195
    // days, so every anchor we send is nonsense. A working sender offers
    // NTP as the alternative and answers timing requests on its own port,
    // which we already do.
    session.timing = airplay::TimingProtocol::kNtp;
    session.timing_port = streamer.local_timing_port();
    session.include_peer_list = false;
    // Match pyatv's identity exactly: it is the one sender we have seen
    // this HomePod answer on NTP.
    session.identity.name = "pyatv";
    session.identity.model = "iPhone14,3";
    session.identity.os_name = "iPhone OS";
    session.identity.os_version = "16.5";
    session.identity.os_build_version = "20F66";
    session.identity.source_version = "690.7.1";
  } else {
    session.peer_addresses.push_back(host);
    session.timing = airplay::TimingProtocol::kPtp;
    session.include_peer_list = true;
    if (!local.empty()) session.local_addresses.push_back(local);
  }

  printf("\nSETUP session (%s)... ", use_ntp ? "NTP" : "PTP");
  fflush(stdout);
  const auto session_body = airplay::build_session_setup(session);
  printf("\n--- request body ---\n%s-------------------\n",
         plist::describe(session_body).c_str());
  auto reply = client.post_plist("SETUP", uri, session_body);
  if (!reply) {
    printf("failed: %s\n", client.last_error().c_str());
    client.teardown(uri);  // do not leak the session
    return 1;
  }
  auto sess = airplay::parse_session_setup(*reply);
  if (!sess) {
    printf("unusable reply:\n%s\n", plist::describe(*reply).c_str());
    client.teardown(uri);  // do not leak the session
    return 1;
  }
  printf("ok  eventPort=%u timingPort=%u\n", sess->event_port,
         sess->timing_port);
  if (sess->timing_peer_addresses.empty()) {
    printf("  receiver returned no timing peer addresses\n");
  } else {
    printf("  receiver timing peers:");
    for (const auto& a : sess->timing_peer_addresses) printf(" %s", a.c_str());
    printf("\n");
  }

  const int event_fd = connect_event_channel(host, sess->event_port);
  printf("event channel... %s\n",
         event_fd >= 0 ? "connected" : "could not connect");
  EventChannel events;
  events.attach(event_fd, client.session_keys().shared_secret);
  events.pump("after connect", true);



  airplay::StreamSetupRequest stream;
  stream.type = airplay::StreamType::kRealtimeAudio;
  // Format bit 11 is PCM/44100/16/2, which is what a working third-party
  // sender negotiates; 18 is ALAC/44100/16/2.
  const bool pcm_mode = (format_bit == 11);
  stream.compression = pcm_mode ? airplay::CompressionType::kPcm
                                : airplay::CompressionType::kAlac;
  stream.audio_format_bit = format_bit;
  stream.control_port = streamer.local_control_port();
  // Match pyatv: streamConnectionID equals the numeric session id in the URI.
  stream.stream_connection_id = session_num;
  // shk is not optional: without it the receiver answers 400. The same key
  // then encrypts every audio packet -- and it is NOT ours to choose. It is
  // the first 32 bytes of the pairing shared secret, raw, no HKDF; transient
  // pairing yields 64, so clamp. Sending a random key here is why this path
  // sent thousands of packets to a receiver that stayed silent: everything
  // on the control plane succeeds and the audio simply never decrypts.
  const Bytes& secret = client.session_keys().shared_secret;
  if (secret.size() < 32) {
    printf("pairing secret is only %zu bytes; cannot derive the audio key\n",
           secret.size());
    client.teardown(uri);  // do not leak the session
    return 1;
  }
  const Bytes shk(secret.begin(), secret.begin() + 32);
  stream.shared_key = shk;
  printf("audio key: first 32 bytes of the %zu-byte pairing secret\n",
         secret.size());

  printf("SETUP stream (bit %d)... ", format_bit);
  fflush(stdout);
  auto sreply = client.post_plist("SETUP", uri,
                                  airplay::build_stream_setup(stream));
  events.pump("after stream SETUP", true);
  if (!sreply) {
    printf("failed: %s\n", client.last_error().c_str());
    client.teardown(uri);  // do not leak the session
    return 1;
  }
  auto sinfo = airplay::parse_stream_setup(*sreply);
  if (!sinfo) {
    printf("unusable reply:\n%s\n", plist::describe(*sreply).c_str());
    client.teardown(uri);  // do not leak the session
    return 1;
  }
  printf("ok (dataPort=%u controlPort=%u)\n", sinfo->data_port,
         sinfo->control_port);

  rtp::AudioStreamer::Config cfg;
  cfg.keys.cipher = rtp::StreamCipher::kChaCha20Poly1305;
  cfg.keys.key = shk;
  cfg.use_ptp = ptp && !use_ntp;
  cfg.raw_pcm = pcm_mode;
  // timing_mode 2: PTP session, but sync packets carry wall-clock NTP.
  cfg.sync_wall_clock = (timing_mode == 2);
  if (cfg.sync_wall_clock) printf("sync clock: 1900-epoch wall clock\n");
  printf("payload: %s\n", pcm_mode ? "raw PCM 1408 B (352 x 2ch x 2B)"
                                    : "ALAC escape frame");
  cfg.local_address = iface;
  cfg.receiver_address = host;
  cfg.receiver_data_port = sinfo->data_port;
  cfg.receiver_control_port = sinfo->control_port;
  if (!streamer.start(cfg)) {
    printf("streamer failed to start: %s\n", streamer.last_error().c_str());
    client.teardown(uri);  // do not leak the session
    return 1;
  }

  if (ptp) {
    // Give the role election its listening window, then report what we are
    // and -- if slaved -- whether the clock actually converged.
    printf("PTP settling");
    fflush(stdout);
    for (int i = 0; i < 20; ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(200));
      if (streamer.ptp_is_slave() && streamer.ptp_has_offset()) break;
      if (!streamer.ptp_is_slave() && streamer.ptp_delay_requests() > 0) break;
      if (i % 4 == 0) { printf("."); fflush(stdout); }
    }
    if (streamer.ptp_is_slave()) {
      printf(" slave to %s, %s",
             streamer.ptp_master_identity().c_str(),
             streamer.ptp_has_offset()
                 ? (streamer.ptp_synchronised() ? "synchronised (full cycle)"
                                                : "offset known")
                 : "NO offset");
      if (streamer.ptp_has_offset()) {
        printf(" (offset %lld ns, %u samples)",
               static_cast<long long>(streamer.ptp_offset_ns()),
               streamer.ptp_sync_samples());
      }
      printf("\n");
    } else {
      printf(" master, %llu delay requests\n",
             static_cast<unsigned long long>(streamer.ptp_delay_requests()));
    }
  }

  // Match pyatv's control sequence: volume, progress, RECORD, feedback, FLUSH.
  const uint32_t start_rtp = streamer.start_timestamp();
  const uint16_t start_seq = streamer.start_sequence();
  const std::string rtp_info = "seq=" + std::to_string(start_seq) +
                               ";rtptime=" + std::to_string(start_rtp);

  {
    rtsp::Request vol;
    vol.method = "SET_PARAMETER";
    vol.uri = uri;
    vol.headers["Content-Type"] = "text/parameters";
    // AirPlay volume is dB, -30 (quiet) to 0 (full), -144 for mute.
    const std::string body =
        "volume: " + std::to_string(airplay::Session::percent_to_db(80));
    vol.body.assign(body.begin(), body.end());
    auto vr = client.exchange(vol);
    printf("volume -> %.1f dB (%s)\n", airplay::Session::percent_to_db(80),
           vr && vr->ok() ? "accepted" : "no answer");
    events.pump("after volume", true);
  }

  {
    rtsp::Request prog;
    prog.method = "SET_PARAMETER";
    prog.uri = uri;
    prog.headers["Content-Type"] = "text/parameters";
    const uint32_t end_rtp = start_rtp + static_cast<uint32_t>(pcm.size() / 2);
    const std::string body = "progress: " + std::to_string(start_rtp) + "/" +
                             std::to_string(start_rtp) + "/" +
                             std::to_string(end_rtp);
    prog.body.assign(body.begin(), body.end());
    auto pr = client.exchange(prog);
    printf("progress -> %s\n", pr && pr->ok() ? "accepted" : "no answer");
    events.pump("after progress", true);
  }

  {
    rtsp::Request dmap;
    dmap.method = "SET_PARAMETER";
    dmap.uri = uri;
    dmap.headers["Content-Type"] = "application/x-dmap-tagged";
    dmap.headers["Session"] = "0";
    dmap.headers["RTP-Info"] = rtp_info;
    // Minimal empty DMAP listing container ("mlit" + uint32 BE length 0).
    dmap.body = {'m', 'l', 'i', 't', 0, 0, 0, 0};
    auto dr = client.exchange(dmap);
    printf("DMAP -> %s\n", dr && dr->ok() ? "accepted" : "no answer");
    events.pump("after DMAP", true);
  }

  printf("RECORD... ");
  fflush(stdout);
  rtsp::Request rec;
  rec.method = "RECORD";
  rec.uri = uri;
  auto rresp = client.exchange(rec);
  const bool recorded = rresp && rresp->ok();
  if (recorded) {
    const std::string lat = rresp->header("Audio-Latency");
    printf("ok (Audio-Latency=%s)\n", lat.empty() ? "none" : lat.c_str());
  } else {
    // Keep going: whether audio flows without an acknowledged RECORD is
    // itself the thing we want to find out.
    printf("failed: %s\n", rresp ? ("HTTP " + std::to_string(rresp->status) +
                                    " " + rresp->reason)
                                        .c_str()
                                 : client.last_error().c_str());
    printf("  streaming anyway to see whether the receiver takes audio\n");
  }
  events.pump("after RECORD", true);

  if (recorded) {
    {
      rtsp::Request fb;
      fb.method = "POST";
      fb.uri = "/feedback";
      auto fr = client.exchange(fb);
      printf("feedback -> %s\n", fr && fr->ok() ? "accepted" : "no answer");
      events.pump("after feedback", true);
    }

    {
      rtsp::Request fl;
      fl.method = "FLUSH";
      fl.uri = uri;
      fl.headers["Range"] = "npt=0-";
      fl.headers["Session"] = "0";
      fl.headers["RTP-Info"] = rtp_info;
      auto flr = client.exchange(fl);
      const std::string rtpi = flr ? flr->header("RTP-Info") : "";
      printf("FLUSH (%s) -> %s (reply RTP-Info=%s)\n", rtp_info.c_str(),
             flr && flr->ok() ? "accepted" : "no answer",
             rtpi.empty() ? "none" : rtpi.c_str());
      events.pump("after FLUSH", true);
    }
  }

  // Prefill before releasing the pacer, so the first packets carry audio
  // rather than silence.
  size_t offset = 0;
  {
    const size_t prefill = std::min<size_t>(44100 / 2, pcm.size() / 2);
    offset += streamer.push(pcm.data(), prefill);
  }
  streamer.begin_playback();

  printf("\nstreaming %zu frames...\n", pcm.size() / 2);
  auto next_feedback =
      std::chrono::steady_clock::now() + std::chrono::seconds(2);
  while (offset < pcm.size() / 2) {
    const size_t chunk = std::min<size_t>(1024, pcm.size() / 2 - offset);
    const size_t written = streamer.push(pcm.data() + offset * 2, chunk);
    offset += written;
    events.pump("streaming", false);
    const auto now = std::chrono::steady_clock::now();
    if (recorded && now >= next_feedback) {
      rtsp::Request fb;
      fb.method = "POST";
      fb.uri = "/feedback";
      client.exchange(fb);
      next_feedback = now + std::chrono::seconds(2);
    }
    if (written < chunk) {
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
  }
  streamer.drain(std::chrono::seconds(5));
  events.pump("after streaming", true);
  std::this_thread::sleep_for(std::chrono::milliseconds(500));
  events.pump("after tail", true);
  printf("event channel: %d requests, %d answered\n", events.requests,
         events.answered);

  printf("sent %llu packets, %llu sync packets, %llu timing replies, "
         "%llu underruns\n",
         static_cast<unsigned long long>(streamer.packets_sent()),
         static_cast<unsigned long long>(streamer.sync_packets_sent()),
         static_cast<unsigned long long>(streamer.timing_replies()),
         static_cast<unsigned long long>(streamer.underruns()));

  if (ptp) {
    printf("PTP: role=%s, %llu syncs sent, %llu packets seen, %llu delay requests\n",
           streamer.ptp_is_slave() ? "slave" : "master",
           static_cast<unsigned long long>(streamer.ptp_syncs_sent()),
           static_cast<unsigned long long>(streamer.ptp_packets_seen()),
           static_cast<unsigned long long>(streamer.ptp_delay_requests()));
    if (streamer.ptp_is_slave()) {
      printf("     clock: %s, offset %lld ns over %u samples\n",
             streamer.ptp_has_offset() ? "offset known" : "never converged",
             static_cast<long long>(streamer.ptp_offset_ns()),
             streamer.ptp_sync_samples());
    }
    if (streamer.ptp_packets_seen() == 0) {
      printf("  Nothing arrived on 319/320 at all -- not even our own\n"
             "  multicast echo. That points at the macOS firewall or the\n"
             "  wrong interface, not at the receiver.\n");
    }
  }

  printf("receiver sent back: %llu packets (%s)\n",
         static_cast<unsigned long long>(streamer.control_packets_received()),
         streamer.control_activity().c_str());
  if (streamer.control_packets_received() == 0) {
    printf("  Nothing came back on the control port, which is normal when\n"
           "  no packet is lost: a receiver only writes there to ask for a\n"
           "  retransmit. The figure that matters is \"timing replies\"\n"
           "  above -- non-zero means the receiver is querying our clock,\n"
           "  so it has accepted the stream.\n");
  }

  if (ptp && !streamer.ptp_has_offset()) {
    printf("\nNo clock offset was ever established, so the receiver cannot\n"
           "know when our packets are due.\n");
  }

  streamer.stop();
  client.teardown(uri);
  if (event_fd >= 0) ::close(event_fd);
  return 0;
}

// Splits an ADTS AAC file into frames. Each ADTS frame is 1024 samples,
// which matches the 1024-step timestamp seen in the capture.
std::vector<rtp::EncodedFrame> read_adts(const std::string& path) {
  std::vector<rtp::EncodedFrame> frames;
  FILE* f = fopen(path.c_str(), "rb");
  if (!f) return frames;

  Bytes all;
  uint8_t buf[65536];
  size_t n;
  while ((n = fread(buf, 1, sizeof(buf), f)) > 0) all.insert(all.end(), buf, buf+n);
  fclose(f);

  size_t pos = 0;
  while (pos + 7 <= all.size()) {
    // Syncword 0xFFF marks the start of an ADTS header.
    if (all[pos] != 0xFF || (all[pos+1] & 0xF0) != 0xF0) { ++pos; continue; }
    const size_t len = (static_cast<size_t>(all[pos+3] & 0x03) << 11) |
                       (static_cast<size_t>(all[pos+4]) << 3) |
                       (static_cast<size_t>(all[pos+5]) >> 5);
    if (len < 7 || pos + len > all.size()) break;
    const bool crc = (all[pos+1] & 0x01) == 0;
    const size_t hdr = crc ? 9 : 7;
    rtp::EncodedFrame fr;
    // The receiver wants raw AAC, not the ADTS wrapper.
    fr.data.assign(all.begin()+pos+hdr, all.begin()+pos+len);
    fr.samples = 1024;
    frames.push_back(std::move(fr));
    pos += len;
  }
  return frames;
}

// Buffered audio over TCP -- the transport a real sender uses.
int play_buffered(const std::string& host, uint16_t port,
                  const std::string& wav, int format_bit, bool encrypt,
                  int aad_mode, int key_mode) {
  // 45s covers encode, pairing, setup and a 12s clip with room to spare.
  start_watchdog(45);
  if (wav.empty()) {
    printf("buffered mode needs a WAV file\n");
    return 1;
  }

  // The capture shows AAC-LC at 48 kHz in 1024-sample frames. Writing an
  // encoder is not the interesting part, so shell out: afconvert ships
  // with macOS, ffmpeg is the usual choice elsewhere.
  // Next to the source, not /tmp: the encoder's output is evidence.
  const std::string aac = "resonate_stream.aac";
  ::remove(aac.c_str());

  struct Encoder { const char* name; const char* fmt; };
  const Encoder encoders[] = {
      {"afconvert",
       "afconvert -f adts -d 'aac@48000' -b 256000 '%s' '%s' 2>/dev/null"},
      {"ffmpeg",
       "ffmpeg -y -loglevel error -i '%s' -ar 48000 -ac 2 -c:a aac "
       "-b:a 256k -f adts '%s'"},
  };

  set_phase("encode");
  printf("encoding to AAC 48kHz... ");
  fflush(stdout);
  bool encoded = false;
  for (const auto& e : encoders) {
    const std::string probe = std::string("command -v ") + e.name +
                              " >/dev/null 2>&1";
    if (system(probe.c_str()) != 0) continue;
    char cmd[2048];
    snprintf(cmd, sizeof(cmd), e.fmt, wav.c_str(), aac.c_str());
    if (system(cmd) == 0) {
      printf("(%s) ", e.name);
      encoded = true;
      break;
    }
    printf("[%s failed] ", e.name);
  }
  if (!encoded) {
    printf("\nno usable AAC encoder found.\n"
           "  macOS ships afconvert; elsewhere install ffmpeg.\n");
    return 1;
  }
  auto frames = read_adts(aac);

  // A real sender's frames run 693-1182 bytes on the wire. An encoder emits
  // priming frames at the head that decode to silence and can be a handful
  // of bytes; the receiver closed the connection on every format and AAD
  // combination after exactly one 6-byte frame, so they go.
  size_t primed = 0;
  while (!frames.empty() && frames.front().data.size() < 64) {
    frames.erase(frames.begin());
    ++primed;
  }
  if (!frames.empty()) {
    size_t lo = SIZE_MAX, hi = 0, total = 0;
    for (const auto& f : frames) {
      lo = std::min(lo, f.data.size());
      hi = std::max(hi, f.data.size());
      total += f.data.size();
    }
    const double secs = static_cast<double>(frames.size()) * 1024.0 / 48000.0;
    printf("AAC frames: %zu  bytes min %zu max %zu mean %zu  (~%.0f kbps)",
           frames.size(), lo, hi, total / frames.size(),
           total * 8.0 / secs / 1000.0);
    if (primed) printf("  [dropped %zu priming frame(s)]", primed);
    printf("\n");
  }
  printf("%zu frames (%.1fs)\n", frames.size(),
         frames.size() * 1024.0 / 48000.0);
  if (frames.empty()) return 1;

  rtp::AudioStreamer streamer;   // only for PTP; audio goes over TCP
  const std::string iface = local_address_for(host);
  const bool ptp = streamer.bind_ptp(iface, "02:00:00:00:00:01");
  if (!ptp) printf("PTP unavailable: %s\n", streamer.last_error().c_str());

  rtsp::RtspClient client;
  if (!client.connect(host, port)) {
    printf("connect failed: %s\n", client.last_error().c_str());
    return 1;
  }
  rtsp::RtspClient::PairingOptions opts;
  opts.hkp = 4; opts.protocol = "RTSP/1.0"; opts.transient = true;
  client.set_pairing_options(opts);

  // A working sender asks for /info on this connection before it pairs.
  // The receiver answers our PTP session SETUP without it but ignores the
  // NTP one, so the request sequence itself is a candidate.
  {
    printf("GET /info... ");
    fflush(stdout);
    auto probe_info = client.get_info_plist();
    printf("%s\n", probe_info ? "ok" : client.last_error().c_str());
  }

  {
    const std::string dacp = hex(crypto::random_bytes(8), false);
    std::string dacp_up;
    for (char c : dacp) dacp_up.push_back(static_cast<char>(toupper(c)));
    uint32_t active = 0;
    const Bytes r = crypto::random_bytes(4);
    for (int k = 0; k < 4; ++k) active = (active << 8) | r[k];
    client.set_client_headers("AirPlay/550.10", dacp_up,
                              std::to_string(active));
  }
  printf("pairing... ");
  fflush(stdout);
  if (client.pair_setup("resonate-cli", crypto::PairSetup::kTransientPin) !=
      rtsp::ConnectStatus::kOk) {
    printf("failed: %s\n", client.last_error().c_str());
    return 1;
  }
  printf("ok\n");

  const std::string uri = "rtsp://" + iface + "/" + random_uuid();
  airplay::SessionSetupRequest session;
  session.identity.device_id = "02:00:00:00:00:01";
  session.identity.session_uuid = uri.substr(uri.rfind('/')+1);
  session.identity.mac_address = "02:00:00:00:00:01";
  session.timing = airplay::TimingProtocol::kPtp;
  session.peer_addresses.push_back(host);
  if (!iface.empty()) session.local_addresses.push_back(iface);

  set_phase("setup-session");
  printf("SETUP session... ");
  fflush(stdout);
  auto reply = client.post_plist("SETUP", uri,
                                 airplay::build_session_setup(session));
  if (!reply) { printf("failed: %s\n", client.last_error().c_str()); return 1; }
  auto sess = airplay::parse_session_setup(*reply);
  if (!sess) { printf("unusable reply\n"); return 1; }
  printf("ok eventPort=%u\n", sess->event_port);

  const int event_fd = connect_event_channel(host, sess->event_port);
  printf("event channel... %s\n", event_fd >= 0 ? "connected" : "failed");
  EventChannel events;
  events.attach(event_fd, client.session_keys().shared_secret);
  events.pump("after connect", true);

  // Which buffered format the receiver wants is not advertised in a form
  // we can read, and a wrong guess is a bare 400. Sweep what it listed in
  // /info rather than spending a round trip per attempt. shk is included
  // because type 96 rejected a stream without one.
  auto info = client.get_info_plist();
  std::vector<int> candidates;
  if (info) {
    if (auto caps = airplay::parse_info(*info)) {
      candidates = caps->buffered_formats;
    }
  }
  if (format_bit >= 0) {
    // An explicit bit means exactly that bit: the receiver accepts SETUP for
    // formats a real sender never uses, so "try this first" let the sweep
    // settle on one whose frames it then refused.
    candidates.assign(1, format_bit);
  } else {
    // A capture of macOS streaming to this HomePod shows the Mac advertising
    // only [21, 22, 23] for bufferStream, so the negotiated format is always
    // one of those. Try them ahead of everything else the receiver lists.
    static const int kSenderFormats[] = {21, 22, 23};
    for (auto it = std::rbegin(kSenderFormats); it != std::rend(kSenderFormats);
         ++it) {
      auto found = std::find(candidates.begin(), candidates.end(), *it);
      if (found != candidates.end()) candidates.erase(found);
      candidates.insert(candidates.begin(), *it);
    }
  }

  // The audio key. A verified sender uses the first 32 bytes of the pairing
  // shared secret raw -- no HKDF -- and sends it verbatim in the SETUP
  // plist. Sending a random key instead looks identical on the control
  // plane and then fails on the first frame, which is what we were seeing:
  // the receiver decrypts with the key it derived, not the one we sent.
  const Bytes& secret = client.session_keys().shared_secret;
  Bytes audio_key;
  if (key_mode != 0 && secret.size() >= 32) {
    audio_key.assign(secret.begin(), secret.begin() + 32);
    printf("audio key: first 32 bytes of the %zu-byte pairing secret\n",
           secret.size());
  } else {
    audio_key = crypto::random_bytes(32);
    printf("audio key: random (key_mode 0)\n");
  }

  std::optional<airplay::StreamSetupResponse> sinfo;
  Bytes shk;
  int chosen = -1;
  bool chosen_encrypted = encrypt;

  set_phase("setup-stream-sweep");
  printf("\nSETUP stream (type 103), sweeping %zu formats:\n",
         candidates.size());
  for (int bit : candidates) {
    if (!airplay::audio_format_mask(bit)) continue;
    for (int enc = 0; enc < 2; ++enc) {
      const bool with_key = (enc == 0);  // try encrypted first
      airplay::StreamSetupRequest stream;
      stream.type = airplay::StreamType::kBufferedAudio;
      stream.compression = airplay::CompressionType::kAac;
      stream.audio_format_bit = bit;
      stream.sample_rate = 48000;
      stream.samples_per_frame = 1024;
      {
        const Bytes r = crypto::random_bytes(8);
        uint64_t id = 0;
        for (int i = 0; i < 8; ++i) id = (id << 8) | r[i];
        stream.stream_connection_id = id >> 1;
      }
      Bytes key;
      if (with_key) {
        key = audio_key;
        stream.shared_key = key;
      }

      auto sreply = client.post_plist("SETUP", uri,
                                      airplay::build_stream_setup(stream));
      if (sreply) {
        if (auto parsed = airplay::parse_stream_setup(*sreply)) {
          printf("  bit %-3d %-9s ACCEPTED  dataPort=%u\n", bit,
                 with_key ? "encrypted" : "plain", parsed->data_port);
          sinfo = parsed;
          shk = key;
          chosen = bit;
          chosen_encrypted = with_key;
          break;
        }
      }
      printf("  bit %-3d %-9s %s\n", bit, with_key ? "encrypted" : "plain",
             client.last_error().c_str());
      // A dead connection cannot be swept further.
      if (client.last_error().find("recv") != std::string::npos ||
          client.last_error().find("closed") != std::string::npos) {
        printf("  connection lost; stopping the sweep\n");
        return 1;
      }
    }
    if (sinfo) break;
  }

  if (!sinfo) {
    printf("\nno buffered format was accepted.\n");
    return 1;
  }
  printf("using bit %d, %s\n", chosen, chosen_encrypted ? "encrypted" : "plain");
  const bool use_encryption = chosen_encrypted;

  rtp::BufferedSender sender;
  rtp::BufferedSender::Config cfg;
  cfg.receiver_address = host;
  cfg.data_port = sinfo->data_port;
  cfg.sample_rate = 48000;
  cfg.start_timestamp = 0x10000;
  // A real sender starts the 24-bit sequence high and steps it by one per
  // frame; the increment is what the receiver tracks, so anchor it to the
  // stream's own timeline.
  cfg.head_base = (cfg.start_timestamp / 1024) & 0xFFFFFFu;
  switch (aad_mode) {
    case 0: cfg.aad_mode = rtp::BufferedSender::AadMode::kNone; break;
    case 2: cfg.aad_mode = rtp::BufferedSender::AadMode::kFrameHeader; break;
    case 3: cfg.aad_mode = rtp::BufferedSender::AadMode::kHeadCounter; break;
    default: cfg.aad_mode = rtp::BufferedSender::AadMode::kTimestampRate; break;
  }
  {
    static const char* kAadNames[] = {"none", "timestamp+rate", "frame header",
                                      "head counter"};
    printf("AAD mode %d (%s)\n", aad_mode,
           kAadNames[aad_mode >= 0 && aad_mode < 4 ? aad_mode : 1]);
  }
  if (use_encryption) {
    cfg.keys.cipher = rtp::StreamCipher::kChaCha20Poly1305;
    cfg.keys.key = shk;
  }
  set_phase("tcp-connect");
  printf("connecting audio TCP... ");
  fflush(stdout);
  if (!sender.connect(cfg)) {
    printf("failed: %s\n", sender.last_error().c_str());
    return 1;
  }
  printf("ok\n");

  if (!client.record(uri, 0, cfg.start_timestamp)) {
    printf("RECORD failed: %s (continuing)\n", client.last_error().c_str());
  } else {
    printf("RECORD ok\n");
  events.pump("after RECORD", true);
  }

  {
    rtsp::Request vol;
    vol.method = "SET_PARAMETER";
    vol.uri = uri;
    vol.headers["Content-Type"] = "text/parameters";
    // 0 dB is AirPlay's maximum; -144 is mute.
    const std::string body = "volume: 0.000000\r\n";
    vol.body.assign(body.begin(), body.end());
    auto vr = client.exchange(vol);
    printf("volume -> 0 dB (full) (%s)\n",
           vr && vr->ok() ? "accepted" : "no answer");
  }

  // Anchor the stream: without this the receiver never starts reading.
  set_phase("anchor");
  printf("SETRATEANCHORTIME... ");
  fflush(stdout);
  const uint64_t anchor_ns = streamer.ptp_has_offset()
                                 ? streamer.to_master_now()
                                 : rtp::PtpClock::now_ns();
  const bool anchored = client.set_rate_anchor(uri, 1.0, cfg.start_timestamp,
                                               anchor_ns,
                                               streamer.ptp_clock_identity());
  printf("%s\n", anchored ? "ok" : client.last_error().c_str());

  printf("\nstreaming %zu frames over TCP (one dot = 50 frames)\n",
         frames.size());
  fflush(stdout);
  const auto frame_period = std::chrono::nanoseconds(1000000000ull*1024/48000);
  const auto t0 = std::chrono::steady_clock::now();
  size_t i = 0;
  Bytes inbound;
  set_phase("send-frame-0");
  sender.set_trace(true);   // first frames only; switched off below
  printf("sending frame 0 (%zu bytes)... ", frames.empty() ? 0 : frames[0].data.size());
  fflush(stdout);
  for (; i < frames.size(); ++i) {
    if (i < 3) { set_phase("loop-top"); RS_INFO("loop: top of iteration %zu", i); }
    // The index MUST be cast to the duration's signed rep. Multiplying a
    // chrono duration by a size_t yields common_type<int64_t,size_t>, which
    // is UNSIGNED on LP64; the deadline is then a few microseconds in the
    // past by the time we sleep, so due-now underflows to ~2^64 ns (~584
    // years) and sleep_until never returns. libstdc++ hides this; libc++
    // does not.
    using rep = std::chrono::steady_clock::duration::rep;
    const auto due = t0 + frame_period * static_cast<rep>(i);
    static_assert(std::is_signed<decltype(due.time_since_epoch())::rep>::value,
                  "sleep deadline must use a signed representation");
    std::this_thread::sleep_until(due);
    if (i < 3) { set_phase("post-sleep"); RS_INFO("loop: slept, calling send_frame"); }
    if (!sender.send_frame(frames[i])) {
      printf("\nstopped at frame %zu/%zu: %s\n", i, frames.size(),
             sender.last_error().c_str());
      break;
    }
    sender.poll_inbound(&inbound);
    if (i == 0) {
      set_phase("streaming");
      printf("accepted\n");
      events.pump("after frame 0", true);
      printf("progress: ");
    }
    if (i == 2) sender.set_trace(false);
    if (i % 50 == 0) { printf("."); fflush(stdout); }
    if (i % 10 == 0) events.pump("streaming", false);
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(500));
  sender.poll_inbound(&inbound);

  events.pump("after streaming", true);
  printf("event channel: %d requests, %d answered\n", events.requests,
         events.answered);
  printf("sent %llu frames, %llu bytes\n",
         static_cast<unsigned long long>(sender.frames_sent()),
         static_cast<unsigned long long>(sender.bytes_sent()));
  printf("receiver sent back %zu bytes on the audio connection%s\n",
         inbound.size(),
         inbound.empty() ? " (nothing)" : "");
  if (!inbound.empty()) {
    printf("  %s\n", hex(Bytes(inbound.begin(),
                                inbound.begin()+std::min<size_t>(48, inbound.size()))).c_str());
  }

  sender.close();
  client.teardown(uri);
  if (event_fd >= 0) ::close(event_fd);
  streamer.stop();
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  // Unbuffered: when stdout is redirected to a file it is otherwise fully
  // buffered, and a process that is killed takes its tail with it.
  setvbuf(stdout, nullptr, _IONBF, 0);
  // A closed peer must surface as EPIPE, not kill us where we stand.
  ::signal(SIGPIPE, SIG_IGN);

  // RESONATE_LOG=trace dumps the raw TLV8 pairing exchange.
  const char* lvl = getenv("RESONATE_LOG");
  set_log_level(lvl && std::string(lvl) == "trace" ? LogLevel::kTrace
                                                   : LogLevel::kInfo);

  if (argc < 2) {
    printf("usage:\n"
           "  resonate_cli discover [seconds]\n"
           "  resonate_cli info <address> [port]\n"
           "  resonate_cli probe <address> [port] [pin]\n"
           "        Pairs, then finds which audio format the receiver takes.\n"
           "        Omit the pin to try the fixed transient secret (3939),\n"
           "        which is what screenless receivers accept. Supply the\n"
           "        code shown on screen for receivers that display one.\n"
           "  resonate_cli play <address> [file.wav] [format-bit]\n"
           "        Pairs, sets up a realtime stream and plays. Without a\n"
           "        file it sends a test tone. Format bit defaults to 18.\n"
           "  resonate_cli play2 <address> <file.wav> [bit] [encrypt] [aad 0-3] [key 0-1]\n"
           "        Buffered audio (type 103) over TCP -- the transport a\n"
           "        real sender uses. Needs ffmpeg for AAC encoding.\n");
    return 2;
  }

  const std::string cmd = argv[1];
  if (cmd == "discover") {
    return discover(argc > 2 ? atoi(argv[2]) : 5);
  }
  if (cmd == "play2" && argc > 2) {
    return play_buffered(argv[2], 7000, argc > 3 ? argv[3] : "",
                         argc > 4 ? atoi(argv[4]) : 19,
                         argc > 5 ? atoi(argv[5]) != 0 : true,
                         argc > 6 ? atoi(argv[6]) : 1,
                         argc > 7 ? atoi(argv[7]) : 1);
  }
  if (cmd == "play" && argc > 2) {
    return play(argv[2], 7000, argc > 3 ? argv[3] : "",
                argc > 5 ? atoi(argv[5]) : 0,
                argc > 4 ? atoi(argv[4]) : 18);
  }
  if (cmd == "srpvec" && argc > 5) {
    set_log_level(LogLevel::kOff);
    return srp_vector(argv[2], argv[3], argv[4], argv[5]);
  }
  if (cmd == "probe" && argc > 2) {
    return probe(argv[2], argc > 3 ? static_cast<uint16_t>(atoi(argv[3])) : 7000,
                 argc > 4 ? argv[4] : "");
  }
  if (cmd == "info" && argc > 2) {
    return info(argv[2], argc > 3 ? static_cast<uint16_t>(atoi(argv[3])) : 7000);
  }

  printf("unknown command: %s\n", cmd.c_str());
  return 2;
}
