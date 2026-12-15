import struct, sys
out = sys.argv[1]
# magic "ggml", model_type=1 (CHATGLM), version=2
data = b"ggml" + struct.pack("<ii", 1, 2)
# ModelConfigRecordV2: ggml_type, vocab_size, hidden_size, num_attention_heads,
# num_key_value_heads, num_hidden_layers, intermediate_size, norm_eps(float),
# num_virtual_tokens, rope_theta(float), max_length, eos_token_id, pad_token_id
cfg = struct.pack("<i", 0)          # dtype = F32
cfg += struct.pack("<i", 100)       # vocab_size
cfg += struct.pack("<i", 64)        # hidden_size
cfg += struct.pack("<i", 4)         # num_attention_heads
cfg += struct.pack("<i", 4)         # num_key_value_heads
cfg += struct.pack("<i", 2)         # num_hidden_layers
cfg += struct.pack("<i", 128)       # intermediate_size
cfg += struct.pack("<f", 1e-5)      # norm_eps
cfg += struct.pack("<i", 0)         # num_virtual_tokens
cfg += struct.pack("<f", 10000.0)   # rope_theta
cfg += struct.pack("<i", 4096)      # max_length
cfg += struct.pack("<i", 2)         # eos_token_id
cfg += struct.pack("<i", 0)         # pad_token_id
data += cfg
data += struct.pack("<i", -1)       # proto_size = -1
data += b"\x00" * 64
open(out, "wb").write(data)
print("wrote", out, len(data))
