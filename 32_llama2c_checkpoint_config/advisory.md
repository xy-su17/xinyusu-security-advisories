# llama2.c — unchecked model checkpoint `Config` fields: division by zero (SIGFPE) and out-of-bounds access (CWE-369 / CWE-125 / CWE-787)

**Date:** 2026-12-15
**Target:** karpathy/llama2.c `run.c`, upstream `karpathy/llama2.c` master
**Reporter:** Xinyu.Su — Information Engineering University, Zhengzhou, China (xinyu.su@zut.edu.cn)
**Status:** New. Upstream master is unfixed (verified 2026-12-15). No matching CVE found.

---

## 1. Summary

`run.c` reads the model checkpoint header with
`fread(config, sizeof(Config), 1, file)` and **never validates the seven int
fields** (`dim`, `hidden_dim`, `n_layers`, `n_heads`, `n_kv_heads`,
`vocab_size`, `seq_len`). A crafted checkpoint therefore reaches arithmetic
and pointer computations in `memory_map_weights()` / `build_transformer()` /
`encode()` with attacker-chosen values:

1. `n_heads == 0` — `head_size = p->dim / p->n_heads` performs an integer
   division by zero, terminating the process with **SIGFPE**.
2. an out-of-range `dim` — the weight pointers computed by
   `memory_map_weights()` walk past the mmap'd checkpoint and the first
   forward pass reads out of bounds (**SIGSEGV**; AddressSanitizer reports a
   `heap-buffer-overflow READ of size 8` in `encode()` at `run.c:544`).
3. `vocab_size` inconsistent with the tokenizer — `t->vocab[tokens[i]]` is
   indexed with IDs that exceed the vocabulary allocation (heap OOB read in
   `encode()`).

No bounds check exists on any of the header fields; the only validation is
`fread(...) != 1` (short read) and `abs(vocab_size)` to encode the
"shared weights" sign.

---

## 2. Affected component

| Item | Value |
|---|---|
| Product | karpathy/llama2.c |
| Component | `run.c` |
| Functions | `read_checkpoint()`, `memory_map_weights()`, `build_transformer()`, `build_tokenizer()`, `encode()` |
| Fault lines | `run.c:113` (`dim / p->n_heads`), `run.c:544` (`t->vocab[tokens[i]]`) — line numbers as of master |
| Version | current master (last commit 2024-08-06); no fix upstream |
| Build | gcc -O1 -g `run.c -lm`; ASan build used `-fsanitize=address` |

---

## 3. Root cause

### 3.1 Config header is never validated — `run.c:135-166`

```c
typedef struct {
    int dim;         // transformer dimension
    int hidden_dim;  // for ffn layers
    int n_layers;    // number of layers
    int n_heads;     // number of query heads
    int n_kv_heads;  // number of key/value heads
    int vocab_size;  // vocabulary size
    int seq_len;     // max sequence length
} Config;

void read_checkpoint(char* checkpoint, Config* config, TransformerWeights* weights, ...)
{
    if (fread(config, sizeof(Config), 1, file) != 1) { exit(EXIT_FAILURE); }
    int shared_weights = config->vocab_size > 0 ? 1 : 0;
    config->vocab_size = abs(config->vocab_size);
    ...
    memory_map_weights(weights, config, weights_ptr, shared_weights);
}
```

There is no check that `n_heads > 0`, `dim % n_heads == 0`,
`n_kv_heads > 0`, `dim > 0`, or that the `Config` fields are consistent with
the file size.

### 3.2 Division by zero — `run.c:110-113`

```c
void memory_map_weights(TransformerWeights *w, Config* p, float* ptr, int shared_weights) {
    int head_size = p->dim / p->n_heads;   // n_heads is attacker-controlled
```

With `n_heads == 0` in the checkpoint header the process terminates with
`Floating point exception` (SIGFPE).

### 3.3 Out-of-bounds weight access — `run.c:114-141`

```c
    ptr += p->vocab_size * p->dim;
    ...
    ptr += n_layers * p->dim * (p->n_heads * head_size);
    ...
```

All offsets are computed from the unvalidated header, with no comparison
against `file_size`. A checkpoint whose `dim`/`vocab_size` are larger than
the mapped file makes `ptr` walk past the mapping; the first forward pass
reads out of bounds.

### 3.4 Tokenizer/vocab mismatch — `run.c:544-545`

```c
    sprintf(str_buffer, "%s%s", t->vocab[tokens[i]], t->vocab[tokens[i+1]]);
```

`tokens[i]` come from `tok->vocab_size` (from the same header), while the
vocabulary array is built for `build_tokenizer(..., vocab_size)`. When the
header `vocab_size` is smaller than the tokenizer actually used, the index
exceeds the allocation (heap OOB read).

### 3.5 Observed faults

```
AddressSanitizer: heap-buffer-overflow
READ of size 8
    #0 encode   run.c:544
    #1 generate run.c:736
    #2 main     run.c:959
...
== ERROR: AddressSanitizer: heap-buffer-overflow
```

and with `n_heads == 0`:

```
$ ./run_test bad_n_heads0.bin -n 5 -i hi -z tokenizer.bin
Floating point exception        (returncode -8 = SIGFPE)
```

---

## 4. Proof of concept

`pocs/mkbad-config.py` writes a minimal checkpoint whose `Config` is:

```
dim=64 hidden_dim=128 n_layers=2 n_heads=0 n_kv_heads=2 vocab_size=256 seq_len=16
```

```sh
python3 pocs/mkbad-config.py /tmp/bad_n_heads0.bin 0 2
gcc -O1 -g run.c -lm -o run_test
./run_test /tmp/bad_n_heads0.bin -n 5 -i hi -z tokenizer.bin   # SIGFPE
```

`pocs/mkbad-config.py` with `dim=512` and a 4 KB file:

```sh
python3 pocs/mkbad-config.py /tmp/bad_oob.bin 512 128 2 32 32 256 16 4096
./run_test /tmp/bad_oob.bin -n 5 -i hi -z tokenizer.bin        # SIGSEGV
```

---

## 5. Impact

* **Denial of service** — loading a crafted model crashes `run` (SIGFPE / SIGSEGV).
* **Memory corruption** — out-of-bounds reads (and further out-of-bounds
  pointer arithmetic) occur in the inference path; the crash may leak/consume
  adjacent process memory.

CVSS v3.1 (local, user opens the model file):

`CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H = 5.5`
(if the OOB read is confirmed → `C:L` = 6.1)

---

## 6. Fix

Validate the checkpoint header after `fread`:

```c
if (config->n_heads <= 0 || config->dim <= 0 || config->dim % config->n_heads != 0 ||
    config->n_kv_heads <= 0 || config->n_kv_heads > config->n_heads ||
    config->vocab_size <= 0 || config->seq_len <= 0 || config->n_layers <= 0) {
    /* invalid config */
}
/* also bound every offset computed in memory_map_weights() against *file_size */
```

and reject a `vocab_size` that does not match the tokenizer actually loaded.

---

## 7. Disclosure notes

* Repository `karpathy/llama2.c` has no `SECURITY.md` / security contact and no
  GitHub advisory channel; report through a GitHub issue and the MITRE CNA of
  Last Resort (`cveform.mitre.org`).
* No CVE / GHSA currently covers these `run.c` checkpoint-header defects
  (searched 2026-12-15). llama.cpp has separate, unrelated GGUF CVEs.
