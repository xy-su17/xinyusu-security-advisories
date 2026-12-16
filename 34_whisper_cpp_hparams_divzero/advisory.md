# whisper.cpp — unchecked model `hparams` (`n_audio_head`) causes division by zero on model load (CWE-369)

**Date:** 2026-12-16
**Target:** ggml-org/whisper.cpp `src/whisper.cpp` (`whisper_model_load`, `whisper_build_graph_encoder`), v1.9.6 (current master)
**Reporter:** Xinyu.Su — Information Engineering University, Zhengzhou, China (xinyu.su@zut.edu.cn)
**Status:** New. Upstream master unfixed (verified 2026-12-16). No matching CVE found for this fault.

---

## 1. Summary

`whisper_model_load()` reads the model hyperparameters directly from the model
file with `read_safe()` (a bare `loader->read()` into the destination, with no
validation):

```cpp
read_safe(loader, hparams.n_vocab);
read_safe(loader, hparams.n_audio_ctx);
read_safe(loader, hparams.n_audio_state);
read_safe(loader, hparams.n_audio_head);   // <-- no validation
...
```

The only check performed on the whole hyperparameter block is an
`assert(hparams.n_text_state == hparams.n_audio_state)` in Debug builds
(removed by `NDEBUG` in Release). No field is checked to be positive or
non-zero before it is used as a divisor or array/tensor dimension.

A crafted model file with `n_audio_head = 0` reaches:

```cpp
// whisper_build_graph_encoder(), src/whisper.cpp:2096
const int n_state = hparams.n_audio_state;
const int n_head  = hparams.n_audio_head;   // = 0
const int n_state_head = n_state/n_head;    // integer division by zero -> SIGFPE
```

and terminates the process with `SIGFPE` during model initialization — before
any audio is decoded. The same unchecked `n_head` division also exists in the
decoder and cross-attention graph builders (`src/whisper.cpp:2327`, `:2542`).
All of this is reachable simply by loading a malicious model file.

## 2. Affected component

| Item | Value |
|---|---|
| Product | ggml-org/whisper.cpp |
| Component | `src/whisper.cpp` |
| Functions | `whisper_model_load()`, `whisper_build_graph_encoder()` (`:2096`), decoder (`:2327`), cross-attn (`:2542`) |
| Version | v1.9.6 / current master (verified 2026-12-16); no upstream fix |
| Entry points | `whisper_init_from_file_with_params()`, CLI `whisper-cli -m <file>`, and any binding that loads a model file |

## 3. Root cause

`read_safe<T>()` (`src/whisper.cpp:951`) is an unchecked read:

```cpp
template<typename T>
static void read_safe(whisper_model_loader * loader, T & dest) {
    loader->read(loader->context, &dest, sizeof(T));
    BYTESWAP_VALUE(dest);
}
```

`hparams.n_audio_head` is attacker-controlled and never validated to be
non-zero. `n_state / n_head` at `src/whisper.cpp:2096` divides by zero.

Note on prior work: GitHub issue #3807 / CVE-2026-10298 covered a *different*
consequence of loose hparams handling (n_audio_state = 0 → zero-sized tensor →
NULL deref at whisper.cpp:3688 / GGML_ASSERT at ggml.c:3221, CWE-476/617) and
reported a fix in v1.8.6. Issue #3807 was subsequently closed `not_planned`
without a merged fix; current master does **not** contain that validation.
The fault reported here is a distinct hyperparameter (`n_audio_head`, not
`n_audio_state`), code path (graph-construction division at whisper.cpp:2096,
not tensor allocation), CWE (369) and signal (SIGFPE vs SIGABRT). Although
#3807's suggested validation mentions `n_audio_head <= 0`, it was never
applied, and a single future fix would close both — they are tracked
separately as independent defects. No CVE/GHSA matches an `n_audio_head`
division-by-zero (searched 2026-12-16).

## 4. Proof of concept

`pocs/mk_whisper_fpe.py` writes a minimal 1,347-byte model with a valid `ggml`
magic and `n_audio_head = 0`:

```sh
python3 pocs/mk_whisper_fpe.py evil.bin
./whisper-cli -m evil.bin -f any.wav --no-gpu
# Release:  Floating point exception  (exit 136 = 128 + SIGFPE)
# ASan:     AddressSanitizer: FPE ... whisper_build_graph_encoder src/whisper.cpp:2096
```

Full backtraces are in `evidence/` (`asan-fpe-divzero.txt`,
`release-sigfpe.txt`).

## 5. Impact

* **Denial of service** — loading a crafted model file terminates the process
  with SIGFPE during initialization, before any inference. Reliable in both
  Debug and Release builds, with and without sanitizers.

CVSS v3.1 (local, user opens a model file):

`CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H = 5.5`

CWE-369 (Divide By Zero). Related unchecked-length issues in the same loader
(`filters.n_mel * n_fft` integer overflow → huge `vector::resize`, and the
vocab `n_vocab` consistency check being commented out at `src/whisper.cpp:1604`)
produce additional DoS conditions from the same root cause (unvalidated
lengths read via `read_safe`).

## 6. Fix

Validate hyperparameters immediately after reading, before any use:

```cpp
if (hparams.n_audio_head   <= 0 || hparams.n_text_head   <= 0 ||
    hparams.n_audio_state  <= 0 || hparams.n_text_state  <= 0 ||
    hparams.n_audio_ctx    <= 0 || hparams.n_text_ctx    <= 0 ||
    hparams.n_audio_layer  <= 0 || hparams.n_text_layer  <= 0 ||
    hparams.n_mels         <= 0 || hparams.n_vocab       <= 0) {
    WHISPER_LOG_ERROR("%s: invalid model hyperparameters\n", __func__);
    return false;
}
```

Also re-instate the `n_vocab` consistency check at `src/whisper.cpp:1604` and
bound-check `filters.n_mel * n_fft` / vocab token lengths against the file
size.

## 7. Disclosure notes

* No CVE / GHSA currently covers this `n_audio_head` division-by-zero
  (searched 2026-12-16).
* GitHub issue search for "n_audio_head / division zero / FPE / hparams" on
  ggml-org/whisper.cpp returned no existing report.
* Report via GitHub issue and the MITRE CNA of Last Resort (`cveform.mitre.org`).
