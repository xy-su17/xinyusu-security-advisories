import struct, sys
# usage: llama2c_custom.py out.bin dim hidden_dim n_layers n_heads n_kv_heads vocab_size seq_len size
out, dim, hidden, layers, heads, kvh, vocab, seq, size = sys.argv[1], *map(int, sys.argv[2:10])
with open(out, "wb") as f:
    f.write(struct.pack("7i", dim, hidden, layers, heads, kvh, vocab, seq))
    f.write(b"\x00" * size)
print("wrote", out, [dim, hidden, layers, heads, kvh, vocab, seq], size)
