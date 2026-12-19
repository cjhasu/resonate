# Resonate

Stream audio from an Android phone to a HomePod mini over AirPlay 2, and
control AirPods natively — with a C++ core that builds and tests on Linux.

The core is platform-neutral and has one dependency (OpenSSL). Android is a
thin JNI shim on top. You can develop and test nearly everything on a
desktop, which matters because flashing a Fold for every iteration is slow.

**[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** explains how each part is
handled and why several decisions are not the obvious ones. Start there if
you are reading the code; this README is the protocol logbook.

```
core/                 C++17, no Android types anywhere
  aap/                AirPods control protocol (AAP/AACP)
  airplay/
    dnssd/            mDNS discovery
    crypto/           primitives, TLV8, SRP-6a, HomeKit pairing
    rtsp/             binary plist, RTSP client, encrypted record layer
    rtp/              PTP clock, RTP packetization
    receiver.*        discovered-receiver model
    session.*         facade the platform layer drives
  audio/              ALAC encoder, lock-free ring buffer
platform/android/     JNI bridge, Gradle app, Kotlin services
docs/                 architecture and build notes
tests/                172 unit tests, no external framework
tools/                CLI + validation harnesses
```

## Status

| Component | State | How it is verified |
|---|---|---|
| AAP codec + session | Complete | 23 unit tests |
| mDNS / DNS-SD discovery | Complete | 14 unit tests, incl. malformed input |
| SRP-6a (3072, SHA-512) | Complete | Full exchange vs. a reference server |
| HomeKit pair-setup M1–M6 | Complete | Full handshake vs. a reference accessory |
| HomeKit pair-verify M1–M4 | Complete | Same, plus key-separation checks |
| Binary plist | Complete | Round-trip + **Python `plistlib`** reads our output |
| RTSP + encrypted records | Complete | 15 unit tests incl. tamper and split-read |
| ALAC encoder | Complete (uncompressed frames) | **ffmpeg decodes it bit-exact** |
| PTP clock | Offset/delay math complete | 9 unit tests |
| RTP sender | Complete | 8 unit tests, both ciphers |
| SETUP/RECORD stream wiring | Complete | Works against a real HomePod |
| Transient HomeKit pairing | Complete | Pairs with a real HomePod |
| PTP role election | Complete | Slaves to a HomePod grandmaster |
| Audio playing to a HomePod | **Working** | Realtime path, PCM/44100/16/2, NTP timing |
| Android app, end to end | **Working** | Discovers, pairs, plays on a Galaxy Z Fold |
| Phone-audio capture | Working | `AudioPlaybackCapture`, tried with Spotify |
| Automatic discovery of a HomePod | Working | Unicast sweep; see "Discovery" in the architecture doc |
| Buffered path (stream type 103) | **Not working** | Closes after one frame; see "Open: the buffered path" |
| Android L2CAP transport (AirPods) | Written, untested on device | See the blocker below |

Everything in the first group is tested. Audio has since been played to a
real HomePod mini from both the desktop CLI and the Android app — see
"It plays" below for the working configuration. AirPods control remains
untested on device, for the reason in the blockers section.

### What "verified" means here

Two checks are worth more than the unit tests, because they use independent
implementations rather than grading our own homework:

```
$ tools/validate_alac.sh build/tools/alac_selftest
  Stream #0:0: Audio: alac (alac / 0x63616C61), 44100 Hz, stereo, s16p, 1411 kb/s
  ALAC validation: bit-exact round-trip through ffmpeg

$ build/tools/plist_dump | python3 tools/validate_plist.py
  plistlib validation: all 7 checks passed
```

If the ALAC bitstream were wrong, a HomePod would play noise or nothing, and
you would have no way to tell which layer broke. ffmpeg decoding our output
back to byte-identical PCM rules that out before any hardware is involved.

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/tests/resonate_tests          # 172 tests
./tools/run_checks.sh                 # tests + both validators
```

Needs OpenSSL 3 (`libssl-dev`) and CMake 3.16+. No other dependencies.

For the phone, see **[BUILD_ANDROID.md](BUILD_ANDROID.md)** — the one extra
step is building OpenSSL for the NDK, which `tools/build_openssl_android.sh`
does in a single command.

Find a speaker on your network:

```bash
./build/tools/resonate_cli discover 5
./build/tools/resonate_cli info 192.168.1.42
```

## Two honest blockers

### 1. AirPods ANC control needs a patched Bluetooth stack on most phones

AirPods negotiate L2CAP with Enhanced Retransmission Mode on PSM `0x1001`.
Android's Fluoride stack rejects that FCR mode for app-opened sockets, so
`createL2capChannel` fails. The upstream bug has been open since October 2024.

Google fixed this in Android 16 QPR3 (the March 2026 Pixel drop), but the
fix reaches each vendor on its own schedule.

| Device | Works unrooted? |
|---|---|
| Pixel on Android 16 QPR3+ / Android 17 | Yes |
| ColorOS / OxygenOS 16, realme UI 7 | Yes |
| **Samsung** | Not until One UI 9 / Android 17 |
| Everything else | Not until the vendor ships Android 17 |

Check yours: **Settings → About phone → Software information**. See
[BUILD_ANDROID.md](BUILD_ANDROID.md) step 0.

Where it fails, the only known workaround is an Xposed module hooking
`l2c_fcr_chk_chan_modes` inside the Bluetooth process. That needs root, and
on Samsung hardware rooting trips the Knox fuse permanently — no Wallet, no
Secure Folder, no going back.

What still works unrooted: **battery level**, because it is broadcast in the
BLE manufacturer advertisement rather than over this channel.

`AirPodsConnection` detects this case specifically and reports
`BlockedByBluetoothStack` rather than a generic failure, so the UI can tell
the user the truth instead of "could not connect". Some features also require
spoofing the Device ID vendor to Apple's `0x004C`, which likewise needs a hook.

**Test this first.** Before writing any more of the AirPods path, run the app
on your Fold and see whether the L2CAP connect succeeds. If it does not, that
half of the project is root-gated and worth knowing on day one.

### 2. "Tap to play" cannot be the real Apple gesture

Apple's handoff is U1 ultra-wideband ranging plus a Continuity BLE
advertisement, and the HomePod accepts that handshake only from an Apple
device. Android's UWB API speaks standard FiRa ranging and cannot talk the
proprietary profile. Android's own tap-to-transfer chip is gated behind
`StatusBarManager#updateMediaTapToTransferSenderDisplay`, a system-signature
API.

What is implemented instead:

- **NFC tag** behind the speaker → `resonate://play` intent. Deliberate,
  reliable, and genuinely feels like the Apple gesture.
- **BLE RSSI proximity** (`ProximityScanner`) with a median filter and
  hysteresis, so it does not chatter as you walk past.
- **`MediaRoute2ProviderService`**, so the HomePod appears in the system
  output switcher where people already look.

### A third thing worth knowing early

Streaming *other* apps' audio is the real constraint, not the gesture.
`AudioPlaybackCapture` only captures apps that opt in, and Spotify, YouTube
Music and most streaming services set `allowAudioPlaybackCapture="false"`.
In practice this app streams its own local library or audio it decodes
itself. AirPlay 2 also buffers around two seconds — fine for music, useless
for video sync.


## Findings from a real HomePod mini

Everything below was established against an actual device (AudioAccessory5,1,
srcvers 960.13.1), not inferred. Each cost at least one wrong turn, so they
are recorded here rather than left in the code.

### Pairing

Transient HomeKit pairing, which is what screenless receivers use:

- `X-Apple-HKP: 4` header. Without it the receiver answers **400** before
  looking at the body, which reads like a malformed request rather than a
  missing header.
- SRP PIN is the fixed string **`3939`**. An empty PIN fails at M4 with
  `authentication`, indistinguishable from a wrong password.
- The flags TLV must be the **single byte `0x10`**. A 4-byte uint32 is
  ignored and the receiver silently runs a full pairing instead.
- Transient pairing stops at **M4**. There is no M5/M6 and no pair-verify;
  the control channel is keyed directly from the SRP session key.

### The SRP bug worth knowing about

HomeKit uses two different representations of the generator *in the same
algorithm*:

| value | form of `g` |
|---|---|
| `k = SHA512(N ‖ PAD(g))` | padded to 384 bytes |
| `H(N) XOR H(g)` inside M1 | raw single byte `0x05` |

Padding both is the natural reading of RFC 5054 and is what generic SRP
libraries do. It produces an M1 that every receiver rejects at M4 with the
same `authentication` error you get from a wrong PIN, so it is very easy to
misdiagnose as an access-control problem. `tools/validate_srp.py` pins this
against aiohomekit; a generic library is the wrong oracle here and will
happily agree with the broken version.

### Session and stream SETUP

- The session SETUP must use **PTP**. An NTP session is simply never
  answered — a socket timeout, not an error.
- After the session SETUP, the sender must **open a TCP connection to the
  returned `eventPort`**. Until it does, the receiver accepts the stream
  SETUP and then never answers RECORD. This one costs an unexplained
  five-second timeout with no diagnostic anywhere.
- `shk` is **not optional** in the stream SETUP. Omitting it returns 400.
- `audioFormat` on the wire is the **bit mask**, not the index from
  `supportedAudioFormatsExtended`. Sending the index selects a different
  codec.
- This HomePod accepted realtime format bits 18, 22 and 24 at SETUP. SETUP
  acceptance appears to mean only that the plist parsed — it does not
  confirm the codec.
- `supportedAudioFormatsExtended` supersedes `supportedFormats`: the 64-bit
  mask silently truncates every format index at or above 64, and this
  device advertises eight of them.

### Audio packets

ChaCha20-Poly1305 keyed by `shk`:

```
[12-byte RTP header][ciphertext][16-byte tag][8-byte LE counter]
```

Nonce is four zero bytes then that counter; AAD is header bytes 4..11, the
timestamp and SSRC. The counter starts at the stream's first sequence
number so it matches a receiver that derives the nonce from the sequence
number rather than reading the trailer.

### Timing

- The HomePod announces **itself** as PTP grandmaster (it is a group
  leader, `igl 1`), so the sender must slave to it. The usual AirPlay
  arrangement is the opposite, and both roles are implemented here with a
  listen-first election.
- PTP needs UDP 319/320, which are privileged: the CLI needs `sudo`.
- Pin `IP_MULTICAST_IF` to the interface that reaches the receiver. With
  `INADDR_ANY` on a machine with VPN or VM adapters the packets leave by
  the wrong interface and nothing is received — which looks exactly like
  the receiver ignoring you.
- Sync and Follow_Up alone give a usable offset. Waiting for a full
  four-timestamp cycle blocks forever if the receiver never sends
  Delay_Resp, and the one-way delay it omits is sub-millisecond on a LAN.

## What a real macOS sender actually does

Captured from macOS streaming to this same HomePod (`tcpdump` on the sender,
so every packet is visible). This overturned the main assumption in the
audio path.

**Audio goes over TCP, not UDP.** The capture contains 9337 TCP packets from
the sender to a high port on the receiver, 13.5 MB in 21 seconds, and *no
UDP audio whatsoever*. The only UDP is PTP on 319/320. That is the buffered
stream (type 103, RTP over TCP), not the realtime UDP stream (type 96) this
code implements.

That explains the symptom exactly: the receiver accepts a type 96 SETUP,
answers RECORD, and then ignores every UDP packet, sending nothing back --
not even a retransmit request -- because it is not listening for audio
there.

Other details from the same capture:

- Sender `User-Agent: AirPlay/935.7.1`.
- macOS uses **`X-Apple-HKP: 6`** with `/pair-verify` and `X-Apple-PD: 1`,
  because it has a persistent pairing with the device. Transient pairing
  (HKP 4, PIN 3939) is the path for a sender without stored credentials,
  and that part works here.
- First request is `GET /info?txtAirPlay&txtRAOP` with an `X-Apple-QR: BT`
  header, before the binary-plist `GET /info`.
- The event channel is **actively used**, not merely held open: 89 packets
  from the receiver and 85 back during the session.
- Sample rate on the wire is **48000**, not 44100.
- PTP is unicast peer-to-peer on 319/320 with the unicast flag set; both
  sides send Announce and Sync, and BMCA decides who follows. macOS
  advertises priority 250/240 against the HomePod's 248/247, so the
  HomePod is grandmaster and the sender slaves to it. There is no
  multicast PTP at all.

### What that means for this code

The realtime UDP path here is complete and correct as far as it goes --
pairing, both SETUPs, the event channel, RECORD, timing, ALAC encoding and
the ChaCha20-Poly1305 packet format all work against the device. It just
targets a transport this receiver does not use for playback.

Making it play means implementing the buffered path:

1. Stream type 103 in the stream SETUP.
2. A TCP connection to the returned data port, instead of UDP sends.
3. The buffered framing, which is not a simple length-prefixed stream --
   a 4-byte big-endian length parses the first frame and then fails, so
   the structure needs more capture work.
4. `SETRATEANCHORTIME` to anchor playback, in place of the control-port
   sync packets the realtime path uses.
5. 48 kHz rather than 44.1 kHz.

## It plays

Audio plays to a HomePod mini over the realtime path (stream type 96),
PCM/44100/16/2, transient pairing, NTP timing.

```
resonate_cli play 192.168.1.68 sample.wav 11 1
```

The last missing piece was ordering, not content: **the NTP timing responder
must be answering before the session SETUP that advertises its port.** The
receiver probes the clock source it has been given and, finding nothing,
withholds its reply entirely -- no error, no close. Our timing port was bound
from the start (so it appeared in the SETUP) but the responder thread only
began inside `start()`, which runs after the stream SETUP. pyatv brings its
`TimingServer` up before calling setup; that single difference accounted for
six hours of a silently refused request.

`sent 1567 packets, 13 sync packets, 7 timing replies` -- a non-zero timing
reply count is the signal that the receiver has accepted the clock and the
stream. Nothing arriving on the control port is normal: a receiver only
writes there to ask for a retransmit.

PTP remains implemented and its control plane is fully accepted, but the
receiver schedules nothing against it from this sender; NTP is the working
path. The buffered path (type 103) still closes after one frame and its AAD
construction is still unknown.

### And from the phone

The same path now runs on a Galaxy Z Fold: it discovers the HomePod, pairs,
and plays both a test tone and whatever another app is playing. Four Android
bugs stood between the working CLI and a working app, each fatal on its own,
and none of them in the protocol:

- `startForeground()` with no explicit type asserts *every* type the manifest
  declares. Claiming `mediaProjection` at `onCreate`, before any screen-capture
  consent exists, throws `SecurityException` and kills the process.
- A native library laid out for 4 KB pages will not install on a 16 KB-page
  device. NDK 27 can emit the larger alignment but does not by default.
- `begin_playback()` was never called, so the pacing thread stayed parked and
  not one RTP packet was sent — a flawless negotiation followed by silence.
- `push_audio` filled a `RingBuffer` that `Session` owned from when
  `start_stream()` was a stub. Nothing ever drained it.

Discovery needed its own work: a HomePod on another Wi-Fi band answers
unicast in 5 ms and is never heard from over multicast. See "Discovery" in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Open: the buffered path

Every control-plane step succeeds against a real HomePod mini
(AudioAccessory5,1, 192.168.1.68): discovery, `/info`, transient pairing,
the encrypted RTSP channel, both SETUPs, the event channel, RECORD,
volume, and SETRATEANCHORTIME. Audio still does not play.

- **Buffered (type 103).** The receiver accepts the stream SETUP, accepts
  the TCP connection, reads exactly one frame, and closes. Invariant across
  roughly thirty combinations: format bits 19/21/22/23, four AAD
  constructions, random vs derived audio key, 6-byte vs 286-byte first
  frame, `ct` 3 vs 4.
- **Realtime (type 96).** The receiver accepts everything and silently
  discards the audio: thousands of packets sent, nothing returned, no
  retransmit requests.

### Bugs found and fixed while chasing this

These were all real, and each could independently cause silence:

1. **The audio key is not ours to choose.** It is the first 32 bytes of the
   pairing shared secret, raw, no HKDF; transient pairing yields 64 bytes,
   so it is clamped. Both paths previously sent `random_bytes(32)` as `shk`
   and encrypted with it. Everything on the control plane still succeeds,
   because none of it touches the audio key -- so this hid behind
   "SETUP ok, RECORD ok, volume accepted". Confirmed twice: owntone's
   `chacha_open(session->shared_secret, AIRPLAY_AUDIO_KEY_LEN)`, and
   pair_ap returning `srp_user_get_session_key()` verbatim for transient.
2. **`ct` is an enumeration, not a bitmask**: 1 LPCM, 2 ALAC, 3 AAC,
   4 AAC-ELD, 32 OPUS. We sent 4 for AAC-LC, which announces AAC-ELD. The
   receiver accepts that SETUP and then cannot decode the frames.
3. **Audio format bits**: 18 = ALAC/44100/16/2, 21 = ALAC/48000/24/2,
   22 = AAC-LC/44100/2, 23 = AAC-LC/48000/2. We encode at 48 kHz, so AAC
   must use bit 23. A sweep that stops at the receiver's first acceptance
   picks bit 19, which it accepts and cannot use.
4. **Extra SETUP fields are not free.** `audioFormatIndex`, `ch` and `ss`
   are not sent by a working sender; `audioFormatIndex` gives the receiver
   a second, conflicting statement of the codec. `streamConnectionID` and
   `supportsDynamicStreamID` are always sent and we omitted them.
5. **The event channel must be answered.** The receiver POSTs
   `/command` to it with a CSeq and a binary-plist body and expects a
   `200 OK`, re-sealed with the event keys. We opened the socket and never
   read it. Unanswered, the session is torn down after 25-30 s.
6. **`sleep_until` with an unsigned deadline.** `frame_period * i` with a
   `size_t` index yields `common_type<int64_t, size_t>`, which is unsigned
   on LP64. The frame-0 deadline is microseconds in the past by the time it
   is used, so `due - now` underflows to ~2^64 ns (~584 years) and the
   sender hangs before transmitting a byte. libstdc++ hides this; libc++
   does not, so the unit tests passed on Linux and it hung on the Mac.
7. **SIGPIPE.** A write to a socket the receiver has closed killed the
   process outright -- no error, no crash report, just a silent exit that
   looked like a hang. Fixed with `SO_NOSIGPIPE`, `MSG_NOSIGNAL` and
   ignoring the signal.

### The buffered frame layout, recovered from a capture

`tools/analyze_capture.py` reassembles the audio TCP stream and
`tools/frame_layout.py` characterises it by per-byte entropy over 4000
frames. A real frame is:

```
[4B BE length, including this header]
[4B zero]
[4B BE timestamp]        steps by exactly 1024
[4B BE sample rate]      48000
[3B BE sequence]         byte0 constant, byte1 slow, byte2 fast;
                         equals a session base plus the frame index
[ciphertext]             uniform, ~7.95 bits/byte
[16B Poly1305 tag]
[8B LE frame index]      from 0; low 6 bytes zero at these counts
```

The captured frame 0 declares 1090 = 16 + 3 + 1047 + 16 + 8. Our framing
reproduces this exactly. Note that a real sender pushes 17,490 frames in
21 s -- far faster than real time, filling the receiver's buffer ahead of
playback.

### What a capture cannot settle

The AAD is not recoverable from a capture: the tag does not reveal its
inputs, and every wrong choice fails identically. Four constructions were
tried against the receiver (none, timestamp+rate, the 16-byte header, the
3-byte sequence) with no difference in behaviour.

No public, verified **buffered sender** was found. owntone -- the one
proven sender whose source was consulted -- sends type 96 only. Its
realtime construction is now matched exactly: key, nonce
(`[4 zero][8B LE counter]`), AAD (`header+4`, length 8), wire layout
(`[12B header][cipher][16B tag][8B counter]`), `ct`, format bit, 352
samples per frame, and the full SETUP field set.

### Measured against a sender that works (pyatv)

pyatv streams to this HomePod successfully. `atvremote --debug` plus a
capture of its session gave a reference to diff against, and settled
several questions outright.

What it proves:

- **Third-party senders are not blocked.** `atvremote scan` reports
  `Pairing: NotNeeded` for both AirPlay and RAOP on this HomePod, against
  `Pairing: Mandatory` for the Apple TV and the LG. The pair-verify theory
  is dead: pyatv uses `X-Apple-HKP: 4`, transient, exactly as we do.
- **The audio key is sender-chosen.** pyatv derives `shk` from the event
  keys and its own source says it "doesn't really matter what the key is
  (could be hardcoded)". The receiver uses whatever is sent in the SETUP
  plist, so the original random key was never the problem.
- **The codec is PCM, not ALAC.** Its payload is exactly 1408 bytes --
  352 frames x 2 channels x 2 bytes, raw, no ALAC header -- negotiated as
  `audioFormat 0x800` (bit 11, PCM/44100/16/2) with `ct 1`. Our ALAC escape
  frame is 1412 bytes for the same audio. Bit 11 with `ct 1` is accepted
  where bit 11 with `ct 2` returned 400.
- **The nonce counter is not the sequence number.** pyatv's counter starts
  at 0 while its RTP sequence starts at 59804, so the receiver reads the
  nonce from the 8-byte trailer. We had deliberately tied the two together.

Everything else in its audio packets already matched ours: marker bit on
the first packet, payload type 96, sequence incrementing from a random
start, timestamp stepping by 352, and
`[12B header][cipher][16B tag][8B counter]`.

### What the receiver answers, and what it ignores

Three distinct failure modes, which turn out to be diagnostic:

- **A 400** means the request was parsed and rejected. Reachable.
- **Silence** means it was dropped without a reply -- the harder case.
- **Accepted and then ignored** is the audio path's failure.

Getting from silence to 400 on the NTP session SETUP took four envelope
changes, none of them in the body: `User-Agent: AirPlay/550.10`, and the
`DACP-ID` / `Active-Remote` / `Client-Instance` trio that identifies a RAOP
client, plus a numeric session id in the URI path. Before those, the
receiver ignored the request entirely.

Two bugs of our own were found by printing the request body rather than
reasoning about it:

- `sessionUUID` and the URI path are different values. A real sender puts a
  numeric id in the path and a genuine UUID in `sessionUUID`; ours derived
  one from the other, sending a number where a UUID belongs.
- `random_uuid()` emitted 32 random hex digits, not an RFC 4122 v4 UUID --
  no version nibble, no variant bits.

Neither fixed the silence. With all fifteen body fields, the headers, the
URI form and a preceding `GET /info` matching pyatv byte for byte, this
HomePod still answers our PTP session SETUP immediately and ignores the NTP
one. Running both back to back in the same batch confirms the device is
healthy and the refusal is specific. That difference is still unexplained.

### The event channel gates the session

The receiver answers a session SETUP and then **ignores every subsequent
request on that connection until the event channel it named is connected**.
This was visible for a long time without being understood: the audio
connection worked because we happened to connect the event channel straight
after SETUP, while a second connection that skipped that step had its
RECORD and stream SETUP silently dropped -- no error, no close. Connecting
the channel turned both into `200 OK` with no other change.

The port can be named before it is listening, so connect with retries
(pyatv uses five).

This is worth knowing beyond this bug: a request going unanswered on this
receiver usually means a missing precondition, not a malformed request.

### A remote-control session can be established

pyatv opens two connections: a remote-control session and then the audio
session. Both are reproducible against this HomePod:

```
SETUP   isRemoteControlOnly=true, timingProtocol="None"   -> 200 OK (eventPort)
        connect the event channel                          <- required
RECORD                                                     -> 200 OK
SETUP   streams[{controlType:2, type:130, channelID,
                 clientTypeUUID, clientUUID, seed,
                 wantsDedicatedSocket:true}]               -> 200 OK
```

`clientTypeUUID` is a fixed identifier (`1910A70F-DBC0-4242-AF95-115DB30604E1`);
the other UUIDs and the seed are fresh per session. Note there is no
`GET /info` on this connection and no timing port in the body.

Having a complete remote-control session alongside does **not** make the
receiver answer an NTP audio session SETUP, so the two-connection structure
is not the gate either.

### The NTP refusal: what has been eliminated

This HomePod answers `timingProtocol: PTP` immediately and returns
*nothing at all* for `timingProtocol: NTP` -- not a 400, not a close, no
reply within a 5 s timeout, with the connection left open. pyatv negotiates
NTP against the same speaker and plays. Both were run back to back in one
batch to prove the device was healthy at the time.

Ruled out, each by measurement:

- **The body.** Decoded from pyatv's own bytes with `plistlib`: fifteen
  fields, identical names, types and values to ours (`deviceID` and
  `macAddress` as `AA:BB:CC:DD:EE:FF`, three booleans, `timingPort` an int,
  `timingProtocol` the string `NTP`). Printing our request confirmed the
  match field for field.
- **Too few fields.** A four-field minimal body (owntone's shape) is also
  ignored.
- **Client identity.** `User-Agent: AirPlay/550.10` plus the
  `DACP-ID` / `Active-Remote` / `Client-Instance` trio took the request from
  ignored to parsed (a numeric `sessionUUID` then drew a prompt 400), so the
  receiver does read it -- but a correct body still gets silence.
- **sessionUUID.** Both a non-UUID (32 random hex digits) and a proper
  RFC 4122 v4 UUID; the URI path carries a numeric id separately, as pyatv's
  does.
- **Dictionary key order.** Now sorted, as Apple writes them; plistlib
  still round-trips our output.
- **Request order.** `GET /info` before pairing, as pyatv does.
- **Stray PTP.** NTP mode now binds nothing on 319/320 and emits no PTP at
  all; verified with `lsof` that the ports were free first.
- **CSeq.** Aligned to 1 on the audio connection and 0 on the remote-control
  one, matching a sender whose pairing POSTs carry none. On the
  remote-control connection a SETUP at CSeq 0 followed by RECORD at 1 was
  still ignored until the event channel was connected, which is what
  actually mattered.
- **The record layer.** pyatv's is identical to ours, confirmed by reading
  its source: `[2-byte LE length][ciphertext+tag]`, AAD is the length bytes,
  1024-byte blocks, nonce is four zero bytes prepended to an 8-byte
  little-endian counter, separate in/out counters per record.
- **A missing remote-control session.** Now established in full; the NTP
  audio session is still ignored.
- **The firewall.** Enabled, but `resonate_cli` is explicitly allowed
  incoming connections.
- **Reachability.** Both devices answer ping; the capture shows the receiver
  reaching us on 319/320 and no ICMP rejections beyond two at startup before
  our sockets bound.

What has NOT been compared: the **sealed bytes**. Our RTSP record layer and
pyatv's are both ChaCha20-Poly1305 with a 2-byte LE length prefix, but
neither the capture (encrypted) nor `--debug` (pre-encryption) shows the
record framing. That is the only layer left where a difference can hide --
chunk boundaries, counter handling, AAD. The next step is to instrument
pyatv's transport to dump what it writes to the socket, and diff that
against ours for the same logical request.

Until then, PTP is the usable path: its control plane is fully accepted
(RECORD with `Audio-Latency`, DMAP, feedback, FLUSH, event channel
answered), and our audio and sync packets are byte-identical to pyatv's.
The receiver accepts all of it and plays nothing, which is consistent with
a sender whose clock domain it will not schedule against.

### Still missing from the control sequence

pyatv's order after the stream SETUP, from its own log:

```
SET_PARAMETER volume
SET_PARAMETER progress: 66150/66150/595350
SET_PARAMETER (DMAP metadata)  Session: 0  RTP-Info: seq=...;rtptime=...
RECORD
POST /feedback
FLUSH  Range: npt=0-  RTP-Info: seq=...;rtptime=...
```

`progress`, `POST /feedback` and `FLUSH` are now sent and all three are
accepted; the DMAP metadata request is not implemented. Note that pyatv
anchors at `rtptime=66150` -- 1.5 s at 44.1 kHz -- where we use a random
32-bit start timestamp.

### The remaining structural difference

A real macOS sender pairs with `X-Apple-HKP: 6` (full pair-verify with
persistent keys). We use `X-Apple-HKP: 4` (transient). Transient pairing
grants an encrypted control channel and complete control-plane access --
which is precisely the part that works -- and it is plausible that a
HomePod declines to *render* audio for a sender that is not paired into
the Home. This would explain why realtime audio is discarded, why buffered
is closed after exactly one frame, and why no codec, key, AAD or SETUP
change has moved either. It is a hypothesis, not a finding.

Before building a pair-verify flow, the cheap discriminator is to run a
known-working third-party sender (music-assistant's `airplay-cli`) against
this same HomePod. If it plays, diff against it. If it cannot play either,
the obstacle is not in this code.

## Design notes

**Why the core knows nothing about Android.** Every protocol bug is far
cheaper to find in a desktop test than on a phone. The state machines
(`aap::Session`, `PairSetup`, `PairVerify`, `PtpClock`) own no sockets: you
feed them bytes and ask for bytes back. That is why pair-setup can be tested
against a reference accessory in-process.

**Why OpenSSL and not libsodium.** One dependency instead of two, and the NDK
already ships BoringSSL on recent platform levels, so there is nothing extra
to cross-compile.

**The SRP prime is computed, not pasted.** RFC 3526 defines the 3072-bit
group as `2^3072 − 2^3008 − 1 + 2^64 × (⌊2^2942·π⌋ + 1690314)`. It is derived
from that definition and checked to be a 3072-bit safe prime. A single wrong
hex digit in a 768-digit constant fails pairing with no useful error.

**SRP values are left-padded to the modulus width.** The classic SRP interop
bug: it only bites when a value happens to have a leading zero byte, about
one exchange in 256, which makes it miserable to debug.

**PTP offset uses the IEEE 1588 sign convention** — `offsetFromMaster` is
`local − master`. Use `to_master()` / `to_local()` rather than applying the
sign by hand; backwards puts the stream a full offset out and the receiver
drops every packet.

**ALAC uses uncompressed frames.** Apple's own encoder emits the same frame
type whenever its predictor fails to shrink a block, so decoders handle it
natively. The cost is bitrate (~1.4 Mbit/s vs ~0.8), not fidelity — fine over
Wi-Fi, and it keeps the first working version free of the Rice coder and
adaptive predictor, which is where ALAC encoders usually go wrong. Adding the
compressed path later changes only `encode_frame()`.

**Audio ring buffer is lock-free SPSC.** The RTP sender runs on a deadline and
must never block behind a decoder. Underruns pad with silence, not a repeated
frame — a repeat produces a buzz far more audible than a short gap.

## What is next

1. **The buffered path (type 103).** It still closes after one frame across
   every format, AAD construction and key combination tried. No publicly
   verified buffered *sender* exists to diff against, which is what made the
   realtime path tractable and this one not.
2. **A local-file player.** `MediaExtractor` plus `MediaCodec`, decoding to
   PCM and pushing straight to the sender. Unlike capture it never plays
   locally, so there is nothing to mute.
3. **Check L2CAP on the Fold**, per the blocker above. This is the last
   untested subsystem.
4. **Port 5353 contention.** The shared listener still loses multicast to the
   system responder. The unicast sweep makes it mostly moot, but two sockets
   on separate ports would fix it properly.

## Licence and provenance

The AirPlay and AAP protocol details here come from public reverse
engineering — tyalie's AAP notes, the LibrePods project, and the
shairport-sync / owntone / pyatv ecosystem. None of it is documented by
Apple, and none of this is MFi-licensed. Treat that as the legal context it
is before shipping anything.
