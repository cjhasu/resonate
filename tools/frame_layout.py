#!/usr/bin/env python3
"""Pin down the exact payload layout: prefix width, ciphertext span, trailer."""
import struct, sys, collections, math
exec(open('tools/analyze_capture.py').read().split('def main()')[0])

path, port = sys.argv[1], int(sys.argv[2])
flows = collections.defaultdict(list)
for ts, src, sp, dst, dp, seq, pay in tcp_segments(path):
    if pay and port in (sp, dp):
        flows[(src, sp, dst, dp)].append((seq, ts, pay))
(src, sp, dst, dp), segs = max(flows.items(), key=lambda kv: sum(len(p) for _,_,p in kv[1]))
segs.sort(key=lambda s: s[0]); base = segs[0][0]
buf = bytearray()
for seq, ts, pay in segs:
    pos = seq - base
    if pos < 0: continue
    if pos > len(buf): buf.extend(b'\x00' * (pos - len(buf)))
    buf[pos:pos+len(pay)] = pay

frames, off = [], 0
while off + 16 <= len(buf):
    d, w2, t, r = struct.unpack('>IIII', buf[off:off+16])
    if d < 16 or d > 65535 or off + d > len(buf): break
    frames.append((d, t, bytes(buf[off+16:off+d]))); off += d

print('frames: %d\n' % len(frames))

# 1. Trailer: is the last 8 bytes a LE counter equal to the frame index?
ok = sum(1 for i, f in enumerate(frames)
         if int.from_bytes(f[2][-8:], 'little') == i)
print('=== trailer ===')
print('  last 8 bytes LE == frame index: %d/%d frames' % (ok, len(frames)))
first_bad = next((i for i, f in enumerate(frames)
                  if int.from_bytes(f[2][-8:], 'little') != i), None)
if first_bad is not None:
    print('  first mismatch at frame %d: %d' %
          (first_bad, int.from_bytes(frames[first_bad][2][-8:], 'little')))

# 2. Prefix: head 3 bytes == base + index?
p0 = int.from_bytes(frames[0][2][:3], 'big')
okp = sum(1 for i, f in enumerate(frames)
          if int.from_bytes(f[2][:3], 'big') == p0 + i)
print('\n=== 3-byte head ===')
print('  head == 0x%06x + index: %d/%d frames' % (p0, okp, len(frames)))

# 3. Entropy per byte offset, to locate where random data begins/ends.
def ent(vals):
    c = collections.Counter(vals); n = len(vals)
    return -sum(v/n * math.log2(v/n) for v in c.values())
print('\n=== per-offset entropy (bits, max 8) over 4000 frames ===')
sample = frames[:4000]
print('  head offsets:')
for o in range(0, 10):
    print('    [%2d] %.2f' % (o, ent([f[2][o] for f in sample])))
print('  tail offsets (from end):')
for o in range(-26, 0):
    print('    [%3d] %.2f' % (o, ent([f[2][o] for f in sample])))

# 4. Does ciphertext length relate to a plausible AAC frame size?
print('\n=== size accounting (frames 0-5) ===')
for i in range(6):
    b = frames[i][2]
    print('  f%-3d payload=%4d  minus head3=%4d  minus tag16+ctr8=%4d' %
          (i, len(b), len(b) - 3, len(b) - 3 - 24))
