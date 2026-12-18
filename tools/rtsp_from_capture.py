#!/usr/bin/env python3
"""Pull plaintext RTSP out of a capture and decode any binary plists."""
import sys, collections, plistlib, re
exec(open('tools/analyze_capture.py').read().split('def main()')[0])

path = sys.argv[1]
flows = collections.defaultdict(list)
for ts, src, sp, dst, dp, seq, pay in tcp_segments(path):
    if pay and 7000 in (sp, dp):
        flows[(src, sp, dst, dp)].append((seq, pay))

for key, segs in sorted(flows.items(), key=lambda kv: -sum(len(p) for _, p in kv[1])):
    segs.sort(key=lambda s: s[0]); base = segs[0][0]
    buf = bytearray()
    for seq, pay in segs:
        pos = seq - base
        if pos < 0: continue
        if pos > len(buf): buf.extend(b'\x00' * (pos - len(buf)))
        buf[pos:pos+len(pay)] = pay
    data = bytes(buf)
    # Only flows that still look like plaintext RTSP.
    if b'RTSP/1.0' not in data[:4096] and b'/info' not in data[:4096]:
        continue
    print('=== %s:%d -> %s:%d  (%d bytes) ===' % (key[0], key[1], key[2], key[3], len(data)))
    for m in re.finditer(rb'bplist00', data):
        start = m.start()
        for end in (len(data), *[x.start() for x in re.finditer(rb'(RTSP/1\.0|GET |POST |SETUP )', data[start:])]):
            try:
                blob = data[start:start+end] if end < len(data) else data[start:]
                pl = plistlib.loads(blob)
            except Exception:
                continue
            if not isinstance(pl, dict):
                continue
            keys = [k for k in pl if 'udio' in k or 'ormat' in k or k in ('name','model')]
            if not keys:
                break
            print('  plist at %d: %s' % (start, pl.get('model') or pl.get('name') or ''))
            for k in keys:
                v = pl[k]
                if k in ('name', 'model'):
                    print('    %s = %s' % (k, v)); continue
                print('    %s:' % k)
                if isinstance(v, list):
                    for item in v:
                        print('      %s' % item)
                else:
                    print('      %s' % v)
            break
    print()
