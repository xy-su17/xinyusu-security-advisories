#!/usr/bin/env python3
"""Generate the 8 MB single-line plain-text sample that reproduces the same stall (format-independent)."""
import sys

out = sys.argv[1] if len(sys.argv) > 1 else "txt_8.txt"
size_mb = int(sys.argv[2]) if len(sys.argv) > 2 else 8
with open(out, "w") as f:
    f.write("A" * size_mb * 1024 * 1024)
print(f"wrote {out} ({size_mb} MB single line)")
