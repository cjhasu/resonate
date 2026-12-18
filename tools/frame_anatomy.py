#!/usr/bin/env python3
"""Characterise the buffered-audio frame payload: prefix, body, trailer."""
import struct, sys, collections
sys.path.insert(0, 'tools')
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
    declared, w2, tstamp, rate = struct.unpack('>IIII', buf[off:off+16])
    if declared < 16 or declared > 65535 or off + declared > len(buf): break
    frames.append((declared, w2, tstamp, rate, bytes(buf[off+16:off+declared])))
    off += declared
print('parsed %d frames\n' % len(frames))

# How many leading bytes behave like a counter?
print('=== leading-bytes behaviour (first 40 frames) ===')
for width in (2, 3, 4, 6, 8):
    vals = [int.from_bytes(f[4][:width], 'big') for f in frames[:200]]
    deltas = {vals[i+1] - vals[i] for i in range(len(vals)-1)}
    print('  first %d bytes BE: %d distinct deltas %s' %
          (width, len(deltas), sorted(deltas)[:6] if len(deltas) <= 6 else 'varied'))

pref = [int.from_bytes(f[4][:3], 'big') for f in frames]
bad = [i for i in range(len(pref)-1) if (pref[i+1] - pref[i]) != 1]
print('\n3-byte prefix increments by 1 across all %d frames: %s' % (len(frames), not bad))
if bad: print('  first break at frame %d: %x -> %x' % (bad[0], pref[bad[0]], pref[bad[0]+1]))
print('  starts at 0x%06x, ends at 0x%06x' % (pref[0], pref[-1]))

print('\n=== byte 3 onward: entropy check (frames 0-7) ===')
for i in range(8):
    b = frames[i][4]
    print('  f%-3d len=%4d  head[0:3]=%s  [3:11]=%s  tail[-16:]=%s' %
          (i, len(b), b[:3].hex(), b[3:11].hex(), b[-16:].hex()))

# Relationship between the prefix counter and the RTP timestamp.
print('\n=== prefix vs timestamp ===')
for i in range(5):
    d, w2, ts, rate, b = frames[i]
    p = int.from_bytes(b[:3], 'big')
    print('  f%-3d ts=%-12d ts/1024=%-12d prefix=%-10d ts/1024-prefix=%d' %
          (i, ts, ts // 1024, p, ts // 1024 - p))
