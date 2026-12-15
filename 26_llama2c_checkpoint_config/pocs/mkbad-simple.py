import struct, sys
# Config: dim, hidden_dim, n_layers, n_heads, n_kv_heads, vocab_size, seq_len
vals = [64, 128, 2, int(sys.argv[1]), int(sys.argv[2]), 256, 16]
with open(sys.argv[3], "wb") as f:
    f.write(struct.pack("7i", *vals))
    f.write(b"\x00" * (4 * 1024))
print("wrote", sys.argv[3], vals)
