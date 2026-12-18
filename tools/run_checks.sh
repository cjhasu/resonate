#!/usr/bin/env bash
# Everything that can be checked without hardware.
set -euo pipefail
cd "$(dirname "$0")/.."

BUILD="${BUILD_DIR:-build}"
cmake -S . -B "$BUILD" -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build "$BUILD" -j"$(nproc)" >/dev/null

echo "=== unit tests ==="
"$BUILD/tests/resonate_tests"

echo
echo "=== binary plist vs Python plistlib ==="
"$BUILD/tools/plist_dump" | python3 tools/validate_plist.py | tail -2

echo
echo "=== SRP vs pysrp (independent implementation) ==="
if python3 -c "import srp" 2>/dev/null; then
  python3 tools/validate_srp.py "$BUILD/tools/resonate_cli" . | tail -5
else
  echo "skipped (pip install srp to enable)"
fi

echo
echo "=== ALAC vs ffmpeg ==="
tools/validate_alac.sh "$BUILD/tools/alac_selftest" | tail -3
