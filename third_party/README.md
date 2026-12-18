# third_party

`openssl-android/` is generated, not checked in. Build it once:

```bash
export ANDROID_NDK_ROOT=$HOME/Android/Sdk/ndk/27.1.12297006
../tools/build_openssl_android.sh
```

That produces `openssl-android/arm64-v8a/{lib,include}` (and x86_64 for the
emulator), which `platform/android/CMakeLists.txt` links against.
