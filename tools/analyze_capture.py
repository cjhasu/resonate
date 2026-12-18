#!/usr/bin/env python3
"""Reassemble the buffered-audio TCP stream from a capture and dump frames.

Answers the question our own sender cannot: what does a real sender actually
put on the wire for stream type 103?
"""
import struct, sys, collections

def packets(path):
    with open(path, 'rb') as f:
        gh = f.read(24)
        magic = gh[:4]
        if magic == b'\xd4\xc3\xb2\xa1':   endian, nano = '<', False
        elif magic == b'\xa1\xb2\xc3\xd4': endian, nano = '>', False
        elif magic == b'\x4d\x3c\xb2\xa1': endian, nano = '<', True
        else: raise SystemExit('not a classic pcap: %r' % magic)
        linktype = struct.unpack(endian + 'I', gh[20:24])[0]
        while True:
            hdr = f.read(16)
            if len(hdr) < 16: return
            ts_s, ts_u, incl, orig = struct.unpack(endian + 'IIII', hdr)
            data = f.read(incl)
            if len(data) < incl: return
            yield (ts_s + ts_u / (1e9 if nano else 1e6)), linktype, data

def tcp_segments(path):
    """Yield (ts, src, sport, dst, dport, seq, payload)."""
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
        if ip[9] != 6: continue
        total = struct.unpack('>H', ip[2:4])[0]
        src = '.'.join(str(b) for b in ip[12:16])
        dst = '.'.join(str(b) for b in ip[16:20])
        tcp = ip[ihl:total] if total else ip[ihl:]
        if len(tcp) < 20: continue
        sport, dport, seq = struct.unpack('>HHI', tcp[:8])
        doff = (tcp[12] >> 4) * 4
        yield ts, src, sport, dst, dport, seq, tcp[doff:]

def main():
    path = sys.argv[1]
    want_port = int(sys.argv[2]) if len(sys.argv) > 2 else None

    flows = collections.defaultdict(list)
    for ts, src, sp, dst, dp, seq, pay in tcp_segments(path):
        if pay:
            flows[(src, sp, dst, dp)].append((seq, ts, pay))

    ranked = sorted(flows.items(), key=lambda kv: -sum(len(p) for _, _, p in kv[1]))
    print('=== TCP flows carrying payload (top 8) ===')
    for (src, sp, dst, dp), segs in ranked[:8]:
        print('  %-21s -> %-21s %6d segs %10d bytes' %
              ('%s:%d' % (src, sp), '%s:%d' % (dst, dp), len(segs),
               sum(len(p) for _, _, p in segs)))

    cand = [kv for kv in ranked if want_port in (kv[0][1], kv[0][3])] if want_port else ranked
    if not cand:
        print('\nno flow on port %s' % want_port); return
    (src, sp, dst, dp), segs = cand[0]
    print('\n=== reassembling %s:%d -> %s:%d ===' % (src, sp, dst, dp))

    # Order by sequence, dropping retransmits/overlap.
    segs.sort(key=lambda s: s[0])
    base = segs[0][0]
    buf = bytearray()
    for seq, ts, pay in segs:
        pos = seq - base
        if pos < 0: continue
        if pos > len(buf):
            buf.extend(b'\x00' * (pos - len(buf)))
        buf[pos:pos + len(pay)] = pay
    print('reassembled %d bytes' % len(buf))

    # Walk the frame headers: [4B len][4B ?][4B timestamp][4B sample rate]
    print('\n=== first 12 frames ===')
    print('  %4s %8s %10s %10s %10s %8s  %s' %
          ('#', 'declared', 'word2', 'timestamp', 'rate', 'payload', 'first 16 payload bytes'))
    off, n, sizes, prev_ts = 0, 0, [], None
    while off + 16 <= len(buf) and n < 4000:
        declared, w2, tstamp, rate = struct.unpack('>IIII', buf[off:off+16])
        if declared < 16 or declared > 65535 or off + declared > len(buf):
            print('  !! frame %d at offset %d: implausible length %d' % (n, off, declared))
            break
        body = bytes(buf[off+16:off+declared])
        if n < 12:
            delta = '' if prev_ts is None else ' (+%d)' % ((tstamp - prev_ts) & 0xffffffff)
            print('  %4d %8d %10d %10d%s %10d %8d  %s' %
                  (n, declared, w2, tstamp, delta, rate, len(body), body[:16].hex()))
        prev_ts = tstamp
        sizes.append(len(body))
        off += declared
        n += 1

    print('\n=== %d frames parsed, %d bytes consumed of %d ===' % (n, off, len(buf)))
    if sizes:
        import statistics
        print('payload bytes: min %d  max %d  mean %.1f  median %d' %
              (min(sizes), max(sizes), statistics.mean(sizes), statistics.median(sizes)))
        print('first 20 payload sizes:', sizes[:20])

main()
