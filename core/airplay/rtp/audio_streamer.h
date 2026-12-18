// Sends the audio stream: UDP sockets, timing, and the pacing loop.
//
// Timing: HomePods answer a PTP session setup and ignore an NTP one, so PTP
// it is. That means binding UDP ports 319 and 320, which are privileged --
// the process needs root, and bind_ptp() says so plainly rather than failing
// obscurely. The receiver is the grandmaster; we are a slave and only need
// its offset to anchor the stream.
//
// Encryption: the receiver advertises encryption type 0 (none) in its `et`
// list, so the first working version sends plain ALAC and omits the stream
// key from SETUP. Turning encryption on later is a matter of setting the
// key here and in StreamSetupRequest.
#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <map>
#include <mutex>
#include <string>
#include <thread>

#include "core/airplay/rtp/ptp_clock.h"
#include "core/airplay/rtp/rtp_sender.h"
#include "core/audio/alac_encoder.h"
#include "core/audio/ring_buffer.h"

namespace resonate::rtp {

class AudioStreamer {
 public:
  struct Config {
    std::string receiver_address;
    uint16_t receiver_data_port = 0;
    uint16_t receiver_control_port = 0;
    uint32_t sample_rate = 44100;
    uint8_t channels = 2;
    uint32_t frames_per_packet = audio::kAirplayFramesPerPacket;
    // Send the samples raw rather than ALAC-wrapped. A capture of pyatv
    // playing successfully to a HomePod mini shows a 1408-byte payload --
    // exactly 352 frames x 2 channels x 2 bytes, with no ALAC header -- so
    // it negotiates PCM/44100/16/2 (format bit 11, ct 1). Our ALAC escape
    // frame is 1412 bytes for the same audio.
    // The 20-byte sync packet is an AirPlay 1 / RAOP construct, and the one
    // sender we have watched play to this HomePod pairs it with NTP wall
    // clock while negotiating NTP timing. We negotiate PTP and send PTP
    // master time, which is self-consistent but untested against the
    // receiver. Set this to send 1900-epoch wall clock even under PTP.
    bool sync_wall_clock = false;
    bool raw_pcm = false;
    StreamKeys keys;  // cipher kNone sends plain ALAC
    uint32_t ssrc = 0;
    bool use_ptp = true;
    // Our address on the interface that reaches the receiver. Without it
    // multicast leaves by whichever interface the routing table picks
    // first, which on a machine with VPN or VM adapters is rarely the one
    // the speaker is on.
    std::string local_address;
    // How far ahead of playback the receiver buffers, in frames. 11025 is
    // the 250 ms the stream SETUP asks for.
    // 66150 = 1.5 s at 44.1 kHz, the value a working sender uses; it sits
    // between the latencyMin (11025) and latencyMax (88200) we advertise.
    uint32_t latency_frames = 66150;
  };

  AudioStreamer();
  ~AudioStreamer();

  AudioStreamer(const AudioStreamer&) = delete;
  AudioStreamer& operator=(const AudioStreamer&) = delete;

  // Binds the local sockets. Call before SETUP so the ports can be
  // advertised to the receiver; the receiver's ports are not needed yet.
  bool bind_local();
  // Binds the PTP event and general ports. Returns false without side
  // effects when the process lacks the privilege; `last_error` says so.
  // `device_mac` is the MAC we announce as deviceID in SETUP. The PTP
  // clock identity is derived from it (EUI-64), because receivers tie the
  // timing peer to the device identity -- a random clock id leaves us
  // outside their timing group, and they then ignore the audio entirely.
  bool bind_ptp(const std::string& local_address = {},
                const std::string& device_mac = {});
  bool ptp_bound() const { return ptp_event_fd_ >= 0; }
  // We are the master, so there is nothing to synchronise to. What matters
  // is whether the receiver is listening: a Delay_Req means it has picked
  // us as its grandmaster.
  // Which role we settled into. AirPlay senders are usually the
  // grandmaster, but a HomePod that leads a group already runs its own
  // clock and will not follow ours -- then we must slave to it instead.
  bool ptp_is_slave() const { return ptp_slave_.load(); }
  bool ptp_synchronised() const;
  bool ptp_has_offset() const;
  int64_t ptp_offset_ns() const;
  uint32_t ptp_sync_samples() const;
  std::string ptp_master_identity() const;
  // Our clock identity, and the current instant in the master's timebase,
  // for anchoring a buffered stream.
  Bytes ptp_clock_identity() const { return ptp_clock_identity_; }
  uint64_t to_master_now() const;

  uint64_t ptp_syncs_sent() const { return ptp_syncs_sent_.load(); }
  uint64_t ptp_delay_requests() const { return ptp_delay_reqs_.load(); }
  // Every PTP packet the socket saw, including our own multicast echo.
  uint64_t ptp_packets_seen() const { return ptp_packets_seen_.load(); }

  uint16_t local_timing_port() const { return timing_port_; }
  uint16_t local_control_port() const { return control_port_; }
  uint16_t local_data_port() const { return data_port_; }

  // Starts timing and PTP, but holds the audio pacing thread. The receiver
  // has to be told to RECORD first, and anything sent before then is
  // discarded -- it also drains the buffer, so playback begins with an
  // underrun that sounds like a stutter.
  bool start(const Config& config);

  // Starts ONLY the NTP timing responder, before the session SETUP. A
  // receiver asked to use NTP timing probes the timing port named in that
  // SETUP, and this receiver withholds its reply when a precondition is not
  // met -- exactly as it does until the event channel is connected. Our
  // timing port was bound from the start but nothing answered on it until
  // start(), which runs after the stream SETUP. A working sender has its
  // timing server live before it asks for the session.
  bool start_timing_responder();

  // Releases the pacing thread. Call after RECORD succeeds.
  void begin_playback();
  void stop();
  bool running() const { return running_.load(); }

  // Queues interleaved 16-bit frames. Returns how many were accepted.
  size_t push(const int16_t* samples, size_t frames);

  // Blocks until the buffer has drained, or the timeout expires.
  void drain(std::chrono::milliseconds timeout);

  uint16_t start_sequence() const { return start_sequence_; }
  uint32_t start_timestamp() const { return start_timestamp_; }

  uint64_t packets_sent() const { return packets_sent_.load(); }
  uint64_t timing_replies() const { return timing_replies_.load(); }
  uint64_t sync_packets_sent() const { return sync_packets_.load(); }
  // Anything the receiver sends back on our control or data ports. A
  // receiver that is actually processing the stream asks for retransmits;
  // total silence here means it is ignoring us.
  uint64_t control_packets_received() const { return control_rx_.load(); }
  std::string control_activity() const;
  uint64_t underruns() const;
  const std::string& last_error() const { return last_error_; }

 private:
  void pacing_loop();
  void timing_loop();
  void ptp_loop();
  void control_loop();
  bool send_packet(const Bytes& packet);
  void send_sync_packet(uint32_t rtp_now, bool first);

  Config config_;
  int timing_fd_ = -1;
  int ptp_event_fd_ = -1;
  int ptp_general_fd_ = -1;
  Bytes ptp_clock_identity_;
  std::string ptp_local_address_;
  std::atomic<bool> ptp_slave_{false};
  PtpClock clock_;
  mutable std::mutex ptp_mu_;
  Bytes ptp_master_id_;
  std::atomic<uint64_t> ptp_syncs_sent_{0};
  std::atomic<uint64_t> ptp_delay_reqs_{0};
  std::atomic<uint64_t> ptp_packets_seen_{0};
  std::thread ptp_thread_;
  int control_fd_ = -1;
  int data_fd_ = -1;
  uint16_t timing_port_ = 0;
  uint16_t control_port_ = 0;
  uint16_t data_port_ = 0;

  std::atomic<bool> running_{false};
  std::atomic<bool> playing_{false};
  std::thread pacing_thread_;
  std::thread timing_thread_;
  // The timing responder can run before the stream does, so it needs its own
  // flag: setting running_ early made start() return as a no-op.
  std::atomic<bool> timing_running_{false};

  std::unique_ptr<audio::RingBuffer> ring_;
  std::unique_ptr<audio::AlacEncoder> encoder_;
  std::unique_ptr<RtpSender> sender_;

  uint16_t start_sequence_ = 0;
  uint32_t start_timestamp_ = 0;
  std::atomic<uint64_t> packets_sent_{0};
  std::atomic<uint64_t> timing_replies_{0};
  std::atomic<uint64_t> sync_packets_{0};
  std::atomic<uint64_t> control_rx_{0};
  mutable std::mutex control_mu_;
  std::map<int, uint64_t> control_types_;
  std::thread control_thread_;
  std::string last_error_;
};

}  // namespace resonate::rtp
