#!/usr/bin/env python3
"""Writes a recognisable test clip: 44.1 kHz, 16-bit stereo WAV.

A sine tone is a poor debugging signal -- wrong-codec noise, a half-speed
stream and correct playback can all sound similar. A melody with a clear
beat makes each failure distinguishable by ear:

  right pitch and tempo  -> the chain works
  right notes, too fast  -> sample rate or frame size mismatch
  harsh noise            -> the receiver is decoding our ALAC as some
                            other format
  gaps or stutter        -> pacing or buffer underruns

Usage: python3 tools/make_sample.py sample.wav [seconds]
"""
import array
import math
import struct
import sys

RATE = 44100
path = sys.argv[1] if len(sys.argv) > 1 else "sample.wav"
seconds = float(sys.argv[2]) if len(sys.argv) > 2 else 12.0

# A major arpeggio up and down, two notes per second.
SEMITONE = 2 ** (1 / 12)
def note(n):          # n semitones above A3
    return 220.0 * (SEMITONE ** n)

melody = [0, 4, 7, 12, 16, 12, 7, 4]   # A major arpeggio
note_len = 0.5

samples = array.array("h")
total = int(RATE * seconds)
for i in range(total):
    t = i / RATE
    idx = int(t / note_len) % len(melody)
    # Position within this note, for the envelope.
    frac = (t / note_len) % 1.0
    # Quick attack, exponential decay: a plucked sound, so the start of
    # every note is a sharp edge that a dropout will mangle audibly.
    env = math.exp(-4.0 * frac) * (1.0 - math.exp(-200.0 * frac))

    f = note(melody[idx])
    # Two harmonics so it is clearly a musical note, not a test tone.
    v = (math.sin(2 * math.pi * f * t) +
         0.35 * math.sin(4 * math.pi * f * t) +
         0.15 * math.sin(6 * math.pi * f * t)) / 1.5

    # A soft click on every fourth beat: an obvious metronome for spotting
    # gaps and speed errors.
    beat = int(t / note_len)
    if beat % 4 == 0 and frac < 0.01:
        v += 0.5 * math.sin(2 * math.pi * 1760 * t) * (1 - frac / 0.01)

    s = int(max(-1.0, min(1.0, v * env * 0.6)) * 32767)
    samples.append(s)   # left
    samples.append(s)   # right

data = samples.tobytes()
with open(path, "wb") as f:
    f.write(b"RIFF")
    f.write(struct.pack("<I", 36 + len(data)))
    f.write(b"WAVEfmt ")
    f.write(struct.pack("<IHHIIHH", 16, 1, 2, RATE, RATE * 4, 4, 16))
    f.write(b"data")
    f.write(struct.pack("<I", len(data)))
    f.write(data)

print(f"{path}: {seconds:g}s, {RATE} Hz, stereo, {len(data) + 44} bytes")
