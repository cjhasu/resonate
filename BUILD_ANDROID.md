# Running this on a Galaxy Z Fold

Start-to-finish. Steps 1–5 are one-time.

## 0. Check which One UI you have first

This decides whether AirPods ANC control can work at all on your phone.

**Settings → About phone → Software information.** Note the Android version
and One UI version.

| What you see | AirPods ANC control |
|---|---|
| Android 17 / One UI 9 or later | Should work unrooted — test it |
| Android 16 / One UI 8.x | Blocked; battery level still works |

The underlying fix landed in Android 16 QPR3 on Pixel. Samsung picks these
changes up on its own schedule, so an Android 16 Fold almost certainly still
has the old behaviour. **Nothing about the AirPlay half depends on this** —
streaming to the HomePod works either way.

## 1. Install the toolchain

Android Studio, then **Settings → Languages & Frameworks → Android SDK →
SDK Tools**, tick:

- NDK (Side by side) — 27.x
- CMake — 3.22.1
- Android SDK Platform 35

## 2. Build OpenSSL for the NDK

The NDK doesn't ship a linkable OpenSSL, so build it once. Takes ~10 minutes
and you never touch it again.

```bash
export ANDROID_NDK_ROOT=$HOME/Android/Sdk/ndk/27.1.12297006   # your version
tools/build_openssl_android.sh
```

On macOS the SDK lives at `~/Library/Android/sdk/ndk/<version>`.

You should end up with `third_party/openssl-android/arm64-v8a/lib/libcrypto.a`.
If the build errors before that, nothing else will work — fix it here.

## 3. Turn on developer mode on the Fold

1. **Settings → About phone → Software information**
2. Tap **Build number** seven times
3. Back out to **Settings → Developer options**
4. Enable **USB debugging**
5. Plug into your machine, unlock the phone, accept the RSA prompt

Check it's visible:

```bash
adb devices      # should list your Fold as "device", not "unauthorized"
```

## 4. Build and install

```bash
cd platform/android
./gradlew installDebug
```

First build pulls Gradle and compiles the native core for arm64 — a few
minutes. After that it's incremental.

If Gradle can't find the SDK, create `platform/android/local.properties`:

```properties
sdk.dir=/home/you/Android/Sdk
```

## 5. Same Wi-Fi, and watch out for band steering

The Fold and the HomePod must be on the **same subnet**. Two things commonly
break this on home routers:

- a separate guest network, or a 2.4 GHz/5 GHz split published as two SSIDs
- **AP isolation** / "client isolation", which blocks device-to-device traffic
  outright

mDNS is multicast, so either one makes the HomePod invisible with no error.

## 6. Prove the network path before touching the phone

Do this from a laptop on the same Wi-Fi. It's much faster to debug than the
phone, and it isolates "the network is wrong" from "my code is wrong":

```bash
cmake -S . -B build && cmake --build build -j
./build/tools/resonate_cli discover 5
```

Expected:

```
Kitchen (AudioAccessory5,1) 192.168.1.42:7000 [airplay2,buffered,ptp]
    deviceid       AA:BB:CC:DD:EE:FF
    features       0x4A7FCA00,0xBC354BD0
    ...
```

Nothing found → it's the network, not the code. Fix that first.

Then check the speaker answers RTSP:

```bash
./build/tools/resonate_cli info 192.168.1.42
```

## 7. Run the app

Launch Resonate, grant Bluetooth and notification permissions.

- Your HomePod should appear within a few seconds.
- Tap it. If it asks for a PIN, the HomePod shows one on an Apple device
  or announces it — enter it. That runs pair-setup once; after that the
  pairing is stored and it goes straight to pair-verify.
- Tap **Connect AirPods** to try the control channel.

## What to expect, honestly

**Will work:** discovery, RTSP connection, `GET /info`, the pairing handshake
reaching the receiver, AirPods battery level.

**Won't work yet:** actual audio. SETUP/RECORD isn't wired up — the stream
isn't negotiated and the UDP sockets aren't bound. That's the next piece of
work, and it's the one thing best written against a real HomePod rather than
guessed at.

**Might not work:** ANC switching, per step 0. The app detects this case
specifically and tells you rather than failing silently.

## Watching what happens

```bash
adb logcat -s resonate:V aap:V airplay:V mdns:V rtsp:V pairing:V session:V
```

The native layer logs at debug by default. If pairing fails, `pairing:V`
tells you which message (M2/M4/M6) and why — a wrong PIN looks very
different from a protocol mismatch, and that distinction saves hours.

## If the HomePod rejects pairing

Most likely cause is that it wants to be set up for a non-Apple sender.
On the HomePod, in the Home app: **Settings → AirPlay & HomeKit → Allow
Speaker & TV Access → Anyone on the Same Network**. Password-protected
mode maps to the PIN flow the app already implements.
