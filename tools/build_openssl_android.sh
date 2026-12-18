#!/usr/bin/env bash
#
# Builds OpenSSL 3 as static libs for Android, which the NDK does not ship in
# a linkable form. Run once; the output tree is what the Gradle build points at.
#
#   export ANDROID_NDK_ROOT=$HOME/Android/Sdk/ndk/27.1.12297006
#   tools/build_openssl_android.sh
#
# Produces third_party/openssl-android/<abi>/{lib,include}.
# Takes roughly 5-10 minutes per ABI.
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$PWD"
OPENSSL_VERSION="${OPENSSL_VERSION:-3.3.2}"
API="${ANDROID_API:-30}"
OUT="$ROOT/third_party/openssl-android"

if [[ -z "${ANDROID_NDK_ROOT:-}" ]]; then
  echo "Set ANDROID_NDK_ROOT to your NDK, e.g." >&2
  echo "  export ANDROID_NDK_ROOT=\$HOME/Android/Sdk/ndk/27.1.12297006" >&2
  exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

SRC="$WORK/openssl-$OPENSSL_VERSION"
echo "==> fetching OpenSSL $OPENSSL_VERSION"
curl -fsSL "https://www.openssl.org/source/openssl-$OPENSSL_VERSION.tar.gz" \
  | tar -xz -C "$WORK"

# The NDK toolchain must be on PATH for OpenSSL's Configure to find clang.
HOST_TAG="linux-x86_64"
case "$(uname -s)" in
  Darwin) HOST_TAG="darwin-x86_64" ;;
esac
export PATH="$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/$HOST_TAG/bin:$PATH"
export ANDROID_NDK_HOME="$ANDROID_NDK_ROOT"

for ABI in arm64-v8a x86_64; do
  case "$ABI" in
    arm64-v8a) TARGET="android-arm64" ;;
    x86_64)    TARGET="android-x86_64" ;;
  esac

  echo
  echo "==> building $ABI ($TARGET, API $API)"
  BUILD="$WORK/build-$ABI"
  cp -r "$SRC" "$BUILD"
  pushd "$BUILD" >/dev/null

  ./Configure "$TARGET" \
      -D__ANDROID_API__="$API" \
      no-shared no-tests no-apps no-docs \
      --prefix="$OUT/$ABI" \
      --openssldir="$OUT/$ABI" >/dev/null

  make -j"$(getconf _NPROCESSORS_ONLN)" build_libs >/dev/null
  make install_dev >/dev/null

  popd >/dev/null
  echo "    -> $OUT/$ABI"
done

echo
echo "done. Built:"
find "$OUT" -name "libcrypto.a" -exec ls -lh {} \;
