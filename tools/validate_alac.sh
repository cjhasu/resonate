#!/usr/bin/env bash
# Decodes our ALAC output with ffmpeg and checks it is bit-identical to the
# PCM that went in. ffmpeg is an independent implementation, so this catches
# bitstream errors that a round-trip through our own code never would.
set -euo pipefail

BIN="${1:-build/tools/alac_selftest}"
DIR="$(mktemp -d)"
trap 'rm -rf "$DIR"' EXIT

"$BIN" "$DIR"

echo
ffprobe -hide_banner "$DIR/alac_test.caf" 2>&1 | grep -E "Stream|Duration"

ffmpeg -y -hide_banner -loglevel error \
       -i "$DIR/alac_test.caf" -f s16le -acodec pcm_s16le "$DIR/decoded.pcm"

if cmp -s "$DIR/alac_test.pcm" "$DIR/decoded.pcm"; then
  echo
  echo "ALAC validation: bit-exact round-trip through ffmpeg"
else
  echo "ALAC validation FAILED: decoded output differs from source PCM" >&2
  exit 1
fi
