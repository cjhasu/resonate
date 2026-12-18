#!/usr/bin/env python3
"""Dump the UDP audio flows of a capture and the RTP structure."""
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
    if pay: flows[(src, sp, dst, dp)].append((ts, pay))

print('=== UDP flows (top 8 by bytes) ===')
ranked = sorted(flows.items(), key=lambda kv: -sum(len(p) for _, p in kv[1]))
for (src, sp, dst, dp), pk in ranked[:8]:
    sizes = [len(p) for _, p in pk]
    print('  %-21s -> %-21s %6d pkts %9d bytes  sizes %d..%d' %
          ('%s:%d' % (src, sp), '%s:%d' % (dst, dp), len(pk), sum(sizes),
           min(sizes), max(sizes)))

# The biggest sender->receiver flow is the audio.
for (src, sp, dst, dp), pk in ranked:
    if dst != '192.168.1.68' or len(pk) < 50: continue
    print('\n=== audio flow %s:%d -> %s:%d ===' % (src, sp, dst, dp))
    for i, (ts, p) in enumerate(pk[:8]):
        b0, b1 = p[0], p[1]
        seq = struct.unpack('>H', p[2:4])[0]
        tstamp, ssrc = struct.unpack('>II', p[4:12])
        print('  #%-3d len=%4d  v/flags=%02x pt=%02x(M=%d,PT=%d) seq=%-6d ts=%-12d ssrc=%08x'
              % (i, len(p), b0, b1, b1 >> 7, b1 & 0x7f, seq, tstamp, ssrc))
        print('        head12=%s' % p[:12].hex())
        print('        after=%s' % p[12:28].hex())
        print('        tail24=%s' % p[-24:].hex())
    break
