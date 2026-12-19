# How Resonate is put together

Resonate sends audio from an Android phone to an AirPlay 2 receiver, and
controls AirPods over Apple's proprietary accessory protocol. This document
explains how each part is handled and, more usefully, *why* several of the
decisions are not the obvious ones. The README records what was discovered
about the protocol; this is about the shape of the code.

A note on tone: the hard-won parts are called out as such. AirPlay receivers
reject a malformed request by **saying nothing at all**, so most of the effort
in this project went into learning which silence meant what. Where a rule
looks arbitrary, it is load-bearing, and the comment above it says so.

---

## Quick start

### The desktop CLI

The CLI is the fastest way to test anything in `core/`. It needs OpenSSL 3
and CMake 3.16+, and nothing else.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/tests/resonate_tests      # unit tests
./tools/run_checks.sh             # tests + both validators
```

Find a receiver, then ask it what it supports:

```bash
./build/tools/resonate_cli discover 5
./build/tools/resonate_cli info 192.168.1.68
./build/tools/resonate_cli probe 192.168.1.68
```

`probe` pairs and then reports which audio formats the receiver accepts.
Omit the PIN to use the transient secret `3939`, which is what screenless
receivers take; pass the on-screen code for receivers that display one.

Play to it:

```bash
./build/tools/resonate_cli play 192.168.1.68 sample.wav 11 1
```

The arguments are `play <address> [file.wav] [format-bit] [timing-mode]`.
Without a file it sends a test tone. **Format bit 11 is PCM/44100/16/2 and
timing mode 1 is NTP — that combination is the one that plays.** The default
(bit 18 ALAC, mode 0 PTP) negotiates fine and stays silent, because this
receiver schedules nothing against our PTP clock. The other modes are kept
for testing, not for use.

Success looks like this in the log:

```
sent 1567 packets, 13 sync packets, 7 timing replies
```

A non-zero **timing reply** count is the signal that the receiver has
accepted both the clock and the stream. Nothing arriving on the control port
is normal — a receiver only writes there to ask for a retransmit.

`play2` drives the buffered path (type 103) and does not work; see section 10.

### The Android app

Full instructions, including the One UI version check and the Wi-Fi band
problem, are in **[../BUILD_ANDROID.md](../BUILD_ANDROID.md)**. The short
version, once the SDK and NDK 27 are installed:

```bash
# once: cross-compile OpenSSL for arm64
./tools/build_openssl_android.sh

cd platform/android
export JAVA_HOME=$(/usr/libexec/java_home -v 21)
export PATH="$JAVA_HOME/bin:$HOME/Library/Android/sdk/platform-tools:$PATH"
./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Use `./gradlew clean assembleDebug` after changing a link flag — CMake will
otherwise reuse the existing `.so` and the change will not take effect.

To run it:

1. Put the phone on the **same Wi-Fi** as the receiver. Band steering matters:
   see section 2 on why a receiver on another band is reachable but not
   discoverable.
2. Launch the app. Discovery starts automatically and a sheet offers the
   first speaker found. Tap **Connect**, or pick one from the list, or type
   an address directly if the network is uncooperative.
3. Tap **Test tone** first — it needs no decoder and no other app, so if it
   plays, the whole path works.
4. Tap **Phone audio**, approve the screen-capture prompt, then start
   Spotify or anything else. Turn the phone's own volume down: capture copies
   the audio rather than moving it.
5. The **Diagnostics** tab shows whether packets are leaving and whether the
   receiver is answering.

Watching what the native layer is doing:

```bash
adb logcat -s mdns:V stream:V session:V rtsp:V pairing:V rtp:V
```

Those are the `RS_LOG_TAG` values from `core/`. `JNI_OnLoad` raises the log
level to debug, so the detail is there without a rebuild.

### Which to reach for

Work on the protocol in the CLI and port the result to `Session`. A protocol
bug reproduced in the CLI is debugged in seconds; the same bug on the phone
costs a build, an install and a log capture. The reverse also holds — bugs in
the JNI boundary, the service lifecycle and the audio sources can only be
found on the phone.

---

## 1. The shape of the system

Three layers, each with one job.

| Layer | Lives in | Knows about |
|---|---|---|
| Core | `core/` | Protocol, crypto, sockets. No Android, no JVM. |
| Bridge | `platform/android/jni/` | Translating between the JVM and C++. Nothing else. |
| App | `platform/android/app/` | UI, Android services, permissions, audio sources. |

```mermaid
flowchart TD
  SRC["Spotify, or the test tone"] --> FEED["CaptureFeeder / AudioFeeder<br/>Kotlin"]
  FEED -->|pushAudio| JNI["resonate_jni.cpp"]
  JNI --> SESS["Session<br/>C++ core"]
  SESS -->|"RTSP :7000, encrypted"| RECV["HomePod / Apple TV"]
  SESS -->|"RTP over UDP"| RECV
  RECV -->|"NTP probes, retransmit requests"| SESS
  SESS -->|"state, discovered devices"| JNI
  JNI -->|callbacks| UI["Compose UI"]
```

The core is plain C++17 with OpenSSL and BSD sockets. It builds and runs on
macOS and Linux as a command-line tool (`tools/resonate_cli.cpp`), which is
not incidental — the desktop CLI is where the protocol was worked out, and it
remains the fastest place to test a change. A protocol bug reproduced in the
CLI is debugged in seconds; the same bug on the phone costs a build, an
install, and a log capture.

```
core/
  airplay/
    session.cpp        the facade the app drives
    rtsp/              RTSP client, binary plists
    crypto/            SRP, HomeKit pairing, TLV8, primitives
    rtp/               audio streamer, RTP sender, PTP clock, buffered sender
    dnssd/             mDNS browser, DNS message codec
    receiver.cpp       what a discovered device is
    stream_setup.cpp   the SETUP request bodies
  aap/                 AirPods accessory protocol
  audio/               ALAC encoder, ring buffer
  util/                logging, byte helpers
platform/android/
  jni/resonate_jni.cpp the whole JVM boundary, one file
  app/src/main/java/dev/resonate/
tools/                 CLI and pcap analysis scripts
tests/                 unit tests (172 passing)
```

---

## 2. Discovery

DNS-SD resolves a device in **three** lookups, and all three matter:

1. `PTR` on `_airplay._tcp` / `_raop._tcp` — which instances exist
2. `SRV` on the instance — its hostname and port
3. `A` on that hostname — the address you can actually connect to

`MdnsBrowser` handles all three, plus two problems that only appear on real
networks.

### Two sockets, not one

Port 5353 is already held by the system's own mDNS responder, shared via
`SO_REUSEPORT`. The kernel hands each inbound datagram to exactly **one**
socket of that group, chosen by hashing the 4-tuple — and because the hash
covers the source address, the loss is *consistent per device*. A receiver
whose hash lands on the system responder is invisible forever while others
answer normally.

So the browser keeps two sockets:

- `fd_` bound to 5353, joined to the multicast group on every live interface,
  for the announcements receivers send unprompted. Lossy, by the above.
- `query_fd_` on an ephemeral port of its own, which is where queries are
  *sent from*. Queries carry the QU bit, so replies come back addressed to a
  port nothing else holds and cannot be given to another socket.

The loop `select()`s on both.

### The unicast sweep

Multicast is the premise of mDNS and is not dependable on consumer Wi-Fi. An
access point that does not relay multicast between its bands leaves a
receiver perfectly reachable by unicast yet never heard from — a HomePod on
2.4 GHz is invisible to a phone on 5 GHz while answering a direct connection
in 5 ms.

RFC 6762 permits a one-shot query straight to a host's port 5353, and Apple
receivers answer it. So `sweep_unicast()` asks every address on the subnet
directly. A /24 is 254 small packets, once per browse — less traffic than the
multicast we already generate. Anything wider than a /24 is skipped; sweeping
a /16 would be 65,000 packets.

The sweep runs on the first query and on each explicit refresh, never on the
exponential repeats, so it stays a fallback rather than a scanner.

### Resolving the address

An instance can answer with PTR, SRV and TXT and no A record — nothing
obliges a responder to volunteer the third lookup. `handle_packet()` queues
any SRV target that still lacks an address, and the browse thread asks for it
by name. `merge_records()` applies late-arriving A records to instances
already known, and prefers IPv4 when both families answer.

A receiver is only reported once `usable()` — it has both an address and a
port. Instances that fall short are logged, because "known but addressless"
and "never heard from" are different faults with the same symptom.

---

## 3. Connecting and pairing

`Session::connect()`:

1. `GET /info` before anything else, as a real sender does
2. Transient pairing first — SRP-6a with the fixed PIN `3939`, over
   `X-Apple-HKP: 4`
3. Falling back to stored credentials, then to a PIN the user enters

Transient pairing is what makes this work without the user approving
anything: the receiver accepts a throwaway session key derived from a known
PIN. The shared secret is the raw SRP session key, 64 bytes, and the first 32
become the audio key.

After pairing, every RTSP message is wrapped in an encrypted record layer:

```
[2-byte LE length][ciphertext][16-byte tag]
```

with the length bytes as AAD, 1024-byte blocks, and a nonce of four zero
bytes plus an 8-byte little-endian counter. Separate counters each way.

`PairingStorage.kt` keeps long-term credentials in `EncryptedSharedPreferences`.
Pairings hold secret keys and do not belong in plain preferences.

---

## 4. Setting up a stream

Two SETUP requests, which negotiate different things:

- **Session SETUP** — identity, timing protocol and our timing port. Returns
  the receiver's event port.
- **Stream SETUP** — codec, encryption key, stream type. Returns the data and
  control ports to send audio to.

Then: connect the event channel, `RECORD`, `POST /feedback`, `FLUSH`.

```mermaid
sequenceDiagram
  participant A as Session
  participant R as Receiver
  A->>R: GET /info
  A->>R: pair-setup (SRP, PIN 3939)
  Note over A,R: channel encrypted from here
  A->>A: start timing responder (1)
  A->>R: SETUP (session, NTP, timing port)
  R-->>A: event port
  A->>R: connect event channel (2)
  A->>R: SETUP (stream, codec, key) (3)
  R-->>A: data + control ports
  A->>R: RECORD (rtptime = latency) (4)
  A->>A: begin_playback()
  A->>R: RTP audio + sync
  R-->>A: NTP timing replies
```

The numbers mark the four preconditions below.

### The four preconditions

This receiver enforces its requirements by **silence**, never by an error.
Four things must hold, and `Session::start_stream()` carries them as a header
comment because each one cost hours:

1. **The NTP timing responder must be live before the session SETUP** that
   advertises its port. A receiver asked to use NTP probes that port and
   withholds everything if nothing answers. This was the last one found, and
   the one that finally produced sound.
2. **The event channel must be connected after the session SETUP.** Until it
   is, the receiver ignores the stream.
3. **The declared codec must match the bytes sent.** Announcing AAC-ELD
   (`ct=4`) while sending AAC-LC produces silence, not a complaint.
4. **The first RTP timestamp must equal the advertised latency**, so the
   first sync packet reads "buffered up to zero".

### Timing

PTP needs ports 319 and 320, which are privileged and therefore unavailable
to an Android app. The Android path uses NTP (`timing_mode = 1`), which binds
an ephemeral port and works. The CLI retains all three modes for testing.

---

## 5. The audio path

```
AudioFeeder / CaptureFeeder   (Kotlin, 44.1 kHz stereo 16-bit)
        ↓ bridge.pushAudio
Session::push_audio
        ↓
AudioStreamer::push           (its own queue)
        ↓ pacing thread, released by begin_playback()
RtpSender                     (ChaCha20-Poly1305, 352 frames a packet)
        ↓ UDP
receiver
```

Two things here are easy to get wrong, because both were:

- **`begin_playback()` must be called after RECORD.** `start()` deliberately
  parks the pacing thread: anything sent before RECORD is discarded by the
  receiver *and* drains our buffer, so playback would open on an underrun.
  Forget the call and the session negotiates perfectly and plays nothing.
- **Audio goes into the streamer's queue**, not anywhere else. `Session` used
  to own a `RingBuffer` from when `start_stream()` was a stub; `push_audio`
  filled it and nothing drained it.

352 frames per packet at 44.1 kHz is 125 packets a second. That number is the
reference point on the diagnostics screen.

### Sources

- `AudioFeeder` — a 440 Hz tone. First source deliberately: no decoder, no
  file permissions, no other app. If this plays, the path works.
- `CaptureFeeder` — `AudioPlaybackCapture` over `USAGE_MEDIA|GAME|UNKNOWN`.
  This is a *tap*, not a redirect: the captured app keeps playing locally and
  there is no supported way to silence it. An app that blocks capture returns
  zeroes rather than an error, so the feeder warns after 200 silent reads.

---

## 6. The JVM boundary

One file, `resonate_jni.cpp`. Four mechanisms:

**Symbol binding.** `System.loadLibrary("resonate_jni")` in a companion
`init`. Each `external fun` resolves by convention to
`Java_dev_resonate_core_AirPlayBridge_<name>`. Renaming the class or package
breaks every binding at runtime, not compile time.

**The handle.** `nativeCreate` returns `reinterpret_cast<jlong>` of a
heap-allocated `AirplayHandle`. Kotlin stores it as `handle: Long` and passes
it back on every call. It is a raw pointer in disguise, which is why `close()`
must call `nativeDestroy` and zero it.

**Callbacks from foreign threads.** Discovery and streaming run on C++ threads
the JVM has never seen, and `JNIEnv` is per-thread. `ScopedEnv` calls
`GetEnv`, attaches on `JNI_EDETACHED`, and detaches in its destructor **only
if it attached** — detaching a thread the JVM owns crashes the process. The
listener is held as a global ref with cached `jmethodID`s.

**Audio without a copy.** `nativePushAudio` borrows the `ShortArray` backing
memory with `GetShortArrayElements`, passes the pointer straight down, and
releases with `JNI_ABORT` — "copy nothing back", since we only read.

Local refs are bounded, so every one is deleted explicitly. The discovery
callback creates four strings and deletes four strings; leaking them in a
callback that fires per device would exhaust the table.

Counters cross as a `key=value;…` string (`Session::stats_line`) rather than a
struct, so adding a counter needs no signature change on either side.

---

## 7. Android specifics

**Foreground service type.** The manifest declares
`mediaPlayback|mediaProjection`, and untyped `startForeground()` asserts
*every* declared type. Android 14+ validates a `mediaProjection` claim against
a live screen-capture consent token, so claiming it at `onCreate` throws
`SecurityException` and kills the process. `PlaybackService` passes
`MEDIA_PLAYBACK` explicitly at startup and promotes to include
`MEDIA_PROJECTION` only inside `startCapture()`, after consent, demoting again
on stop.

**16 KB pages.** Devices from Android 15 on run a 16 KB memory page size. A
library laid out for 4 KB pages will not install. The CMake link step passes
`-Wl,-z,max-page-size=16384`, and `useLegacyPackaging = false` keeps the `.so`
uncompressed and aligned in the APK. NDK 27 supports this but does not do it
by default; NDK 28 makes it the default and the flag becomes a no-op.

**MulticastLock.** Without it the Wi-Fi driver drops multicast frames once the
screen turns off and discovery silently stops finding anything.

**Threading.** The UI thread touches Compose state only. `MdnsBrowser` owns a
browse thread, `AudioStreamer` a pacing thread and a timing-responder thread
(on separate flags — sharing `running_` once made `start()` a no-op and hung
the session). Feeders own their own threads. State reaches the UI through the
listener, which hops to the main thread.

---

## 8. The UI

Compose, Material 3, with a deliberate palette in `Theme.kt`: near-black
surfaces, a warm amber accent, a cool mint for the AirPods subsystem so the
two never read as the same control.

- `ConnectSheet.kt` — a modal offering one discovered device, with its
  portrait and a single Connect button. Offered once per launch.
- `DeviceArt.kt` — devices drawn as vectors rather than shipped as bitmaps.
  Sharp at 44 dp and 140 dp, free in the APK, recolours with the theme, and
  avoids using Apple's own product imagery.
- `StatsScreen.kt` — the diagnostics tab. Packets per second against the
  expected 125, plus the three counters that distinguish the failure modes:
  packets sent, timing replies, control packets received. Polled at 2 Hz only
  while that tab is open.

The diagnostics tab exists because of how this protocol fails. Packets going
out with no timing replies means an unmet precondition; replies arriving means
the receiver has accepted the stream; control traffic means it is genuinely
processing it. Those three numbers are the difference between debugging and
guessing.

---

## 9. Testing

`tests/` holds 172 unit tests covering plists, DNS messages, pairing, TLV8,
ALAC and the buffered frame layout. `tools/` holds pcap analysis scripts
written during the protocol work — `analyze_capture.py`, `frame_anatomy.py`,
`sync_compare.py` and others — which parse captures, reassemble TCP, and diff
our packets against a known-good sender's.

The plist encoder is cross-checked against Python's `plistlib`, which catches
encoding mistakes a round-trip test cannot: our own decoder will happily read
our own malformed output.

---

## 10. Known limits

- **The buffered path (type 103) closes after one frame**, across every
  format, AAD construction and key combination tried. Its AAD is unknown and
  no publicly verified buffered *sender* exists. The realtime path (type 96)
  is what works.
- **Port 5353 contention** remains on the shared listener. The unicast sweep
  makes it largely moot, but the trade-off is documented where it lives.
- **Capture cannot silence the captured app.** Turning the phone's volume
  down is the only remedy, and the receiver's ~1.5 s buffer means hearing
  both is an echo rather than a chorus.
