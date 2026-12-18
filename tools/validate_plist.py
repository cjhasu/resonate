#!/usr/bin/env python3
"""Cross-validates the C++ bplist writer against Apple's format.

Python's plistlib is an independent implementation, so if it reads our output
back correctly the encoding is right -- a round-trip through our own parser
could not prove that.

Usage:  build/tools/plist_dump | python3 tools/validate_plist.py
"""
import io
import plistlib
import pprint
import sys

# plistlib needs a seekable stream, and a pipe is not one.
d = plistlib.load(io.BytesIO(sys.stdin.buffer.read()))
pprint.pprint(d)

s = d["streams"][0]
checks = [
    (d["deviceID"] == "AA:BB:CC:DD:EE:FF", "ascii string"),
    (d["name"] == "Küche", "utf-16 string"),
    (d["negative"] == -42, "negative int"),
    (d["ratio"] == 0.25, "real"),
    (s["type"] == 96 and s["audioFormat"] == 262144, "nested ints"),
    (s["isMedia"] is True, "bool"),
    (s["shk"] == bytes(range(1, 9)), "data blob"),
]
failed = [name for ok, name in checks if not ok]
if failed:
    print("FAILED:", ", ".join(failed), file=sys.stderr)
    sys.exit(1)
print("\nplistlib validation: all %d checks passed" % len(checks))
