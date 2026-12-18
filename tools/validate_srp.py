#!/usr/bin/env python3
"""Cross-checks our SRP client against aiohomekit, a HomeKit implementation.

A generic RFC 5054 library is the wrong oracle here. HomeKit hashes the
generator in its minimal form inside M1, while using the modulus-width
padded form for k. Generic libraries pad both, so they agree with an
implementation that every real receiver rejects -- which is exactly the bug
this check now guards against.

Usage:  python3 tools/validate_srp.py build/tools/resonate_cli .
"""
import subprocess
import sys

try:
    import aiohomekit.crypto.srp as hk
except ImportError:
    print("aiohomekit not installed; skipping (pip install aiohomekit)")
    sys.exit(0)

if len(sys.argv) < 3:
    print("usage: validate_srp.py <resonate_cli> <source dir>", file=sys.stderr)
    sys.exit(2)

CLI, SRC = sys.argv[1], sys.argv[2]

USER, PIN = "Pair-Setup", "3939"
salt = bytes.fromhex("beb25379d1a8581eb5a727673a2441ee")
a = int.from_bytes(bytes(range(32)), "big")
b = int.from_bytes(bytes((i * 7 + 13) & 0xFF for i in range(32)), "big")

# Drive both sides from the same pinned secrets.
# Build B the way a HomeKit accessory would, from our pinned salt and b.
import hashlib
x = int.from_bytes(
    hashlib.sha512(salt + hashlib.sha512(f"{USER}:{PIN}".encode()).digest()).digest(),
    "big")
v = pow(hk.GENERATOR_VALUE, x, hk.MODULUS_VALUE)
B = (hk.CLIENT_K_VALUE * v + pow(hk.GENERATOR_VALUE, b, hk.MODULUS_VALUE)) % hk.MODULUS_VALUE

cli = hk.SrpClient(USER, PIN)
cli.a = a
cli.A = pow(cli.g, cli.a, cli.n)
cli.A_b = hk.pad_left(hk.to_byte_array(cli.A), hk.HK_KEY_LENGTH)
cli.set_salt(int.from_bytes(salt, "big"))
cli.set_server_public_key(hk.pad_left(hk.to_byte_array(B), hk.HK_KEY_LENGTH))

B_hex = hk.pad_left(hk.to_byte_array(B), hk.HK_KEY_LENGTH).hex()
a_hex = a.to_bytes(32, "big").hex()

out = subprocess.run([CLI, "srpvec", PIN, salt.hex(), B_hex, a_hex],
                     capture_output=True, text=True).stdout
got = {k.strip(): v.strip()
       for k, v in (l.split("=", 1) for l in out.strip().splitlines() if "=" in l)}


def check(label, ours, theirs):
    ok = ours.lower() == theirs.hex().lower()
    print(f"{label:4} {'MATCH' if ok else 'DIFFER'}")
    if not ok:
        print(f"     ours       : {ours[:64]}...")
        print(f"     aiohomekit : {theirs.hex()[:64]}...")
    return ok


print(f"HomeKit SRP: 3072-bit, SHA-512, user={USER!r}, pin={PIN!r}\n")
ok = check("A", got.get("A", ""), cli.A_b)
ok &= check("K", got.get("K", ""), cli.get_session_key_bytes())
ok &= check("M1", got.get("M1", ""), cli.get_proof_bytes())
print()
print("SRP agrees with aiohomekit" if ok else
      "MISMATCH - our SRP differs from a HomeKit implementation")
sys.exit(0 if ok else 1)
