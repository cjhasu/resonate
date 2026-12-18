#!/usr/bin/env python3
"""Dump the 20-byte RAOP sync packets from a capture."""
import struct, sys, collections
exec(open('tools/analyze_capture.py').read().split('def tcp_segments')[0])

def udp(path):
    for ts, lt, pkt in packets(path):
        off = {1: 14, 113: 16, 0: 4}.get(lt, 14)
        if lt == 1:
            if len(pkt) < 14: continue
            eth = struct.unpack('>H', pkt[12:14])[0]
            if eth == 0x8100:
                off, eth = 18, struct.unpack('>H', pkt[16:18])[0]
            if eth != 0x0800: continue
        ip = pkt[off:]
        if len(ip) < 20 or (ip[0] >> 4) != 4: continue
        ihl = (ip[0] & 0xf) * 4
        if ip[9] != 17: continue
        total = struct.unpack('>H', ip[2:4])[0]
        src = '.'.join(str(b) for b in ip[12:16]); dst = '.'.join(str(b) for b in ip[16:20])
        u = ip[ihl:total] if total else ip[ihl:]
        if len(u) < 8: continue
        sp, dp, ulen = struct.unpack('>HHH', u[:6])
        yield ts, src, sp, dst, dp, u[8:ulen if ulen >= 8 else len(u)]

flows = collections.defaultdict(list)
for ts, src, sp, dst, dp, pay in udp(sys.argv[1]):
    if len(pay) == 20 and dst == '192.168.1.68':
        flows[(src, sp, dst, dp)].append((ts, pay))

for key, pk in sorted(flows.items(), key=lambda kv: -len(kv[1]))[:1]:
    print('=== %s:%d -> %s:%d  (%d sync packets) ===' % (key[0], key[1], key[2], key[3], len(pk)))
    for i, (ts, p) in enumerate(pk[:6]):
        flags, ptype = p[0], p[1]
        seqish = struct.unpack('>H', p[2:4])[0]
        rtp_minus = struct.unpack('>I', p[4:8])[0]
        ntp = struct.unpack('>Q', p[8:16])[0]
        rtp_now = struct.unpack('>I', p[16:20])[0]
        secs = ntp >> 32
        frac = ntp & 0xFFFFFFFF
        print('  #%-2d %s' % (i, p.hex()))
        print('      flags=%02x type=%02x field2=%04x  rtp-latency=%-12d rtp_now=%-12d'
              % (flags, ptype, seqish, rtp_minus, rtp_now))
        print('      ntp=%d.%09d  (%.3f s, %.1f days)'
              % (secs, int(frac * 1e9) >> 32, secs + frac / 2**32, secs / 86400.0))
