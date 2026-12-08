# Heap-buffer-overflow read in FFmpeg's `adrc` audio filter (`libavfilter/af_adrc.c`)

## Summary

A heap-buffer-overflow *read* exists in FFmpeg's `adrc` (Audio Dynamic Range Compression) audio filter. When the number of input samples reaching the filter is not an exact multiple of the filter's `overlap` window, the short final frame returned at EOF causes `drc_channel()` to read `overlap` floats from an input buffer that holds fewer samples. This is deterministically reproducible with the stock `ffmpeg` command-line application using an ordinary WAV input file.

## Affected product

- Product: FFmpeg
- Version: 8.0.git (current master as of 2026-11-19); the affected code dates back to the introduction of the `adrc` filter (commit `3b66757`, 2022-12-19) and is still present unmodified in upstream master.
- Component: `libavfilter/af_adrc.c`
- Build: clang 18 with `--toolchain=clang-asan-ubsan-fuzz`; ASan-instrumented `ffmpeg_g`.

## Root cause

`activate()` requests exactly `overlap` samples:

```c
ret = ff_inlink_consume_samples(inlink, s->overlap, s->overlap, &in);
```

`ff_inlink_consume_samples()` (`libavfilter/avfilter.c:1547`) reduces `min` to the queued sample count once the input status is EOF:

```c
if (li->status_in)
    min = FFMIN(min, ff_framequeue_queued_samples(&li->fifo));
ret = take_samples(li, min, max, &frame);
```

Consequently, when fewer than `overlap` samples remain, a short frame (`in->nb_samples < overlap`) is returned. `filter_frame()` passes this frame to `ff_filter_execute()` without validating `in->nb_samples`. Each worker then unconditionally reads `overlap` floats from the input:

```c
/* libavfilter/af_adrc.c:331 */
memcpy(in_buffer, src, sizeof(*in_buffer) * s->overlap);
```

This reads past the end of the input audio buffer.

`overlap = fft_size / 4`, where `fft_size` is selected by sample rate (`:124-126`): 256 for rates >100000 Hz (overlap 256), 512 for 50000–100000 Hz (overlap 128), and 256 for rates ≤50000 Hz (overlap 64).

## Proof of concept

An attached 572-byte WAV file (`minimal.wav`: 44.1 kHz, stereo, 132 samples) triggers the bug:

```bash
ffmpeg -i minimal.wav -af adrc -c:a pcm_s16le out.wav
```

Reproduced 3/3 times; the process aborts with ASan `heap-buffer-overflow` and exit status 1. A 96 kHz variant produces a larger over-read (`READ of size 512` instead of 256), confirming the over-read scales with `overlap`.

## AddressSanitizer report

```text
ERROR: AddressSanitizer: heap-buffer-overflow
READ of size 256
  #0 __asan_memcpy
  #1 drc_channel  libavfilter/af_adrc.c:331:5
  #2 drc_channels  libavfilter/af_adrc.c:356:9
  #3 worker_func   libavfilter/pthread.c:48:15
0x... is located 0 bytes after 160-byte region
allocated by av_buffer_pool_get -> ff_default_get_audio_buffer
```

A full stack trace is provided in `asan-report.txt`.

## Impact

The defect is a deterministic out-of-bounds heap read of `overlap * sizeof(float)` bytes (64 to 1024 bytes depending on sample rate). The over-read draws from adjacent heap memory; in an instrumented build it causes a reliable abort, and in a production build it is undefined behavior with potential for information disclosure through downstream filter state. It is not a memory write and is not a remote code execution primitive.

Exploitation requires the application to enable the `adrc` filter on an audio stream. `adrc` is a standard built-in filter selectable from any ffmpeg CLI or API processing pipeline.

Estimated CVSS 3.1: AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:L — approximately 5.3 (Medium). This assessment is intentionally conservative.

## Related / sibling code

The following filters use the same `ff_inlink_consume_samples(x, x, &in)` pattern and likewise do not validate `in->nb_samples` before processing; they may be affected by the same class of defect:

- `libavfilter/af_apsyclip.c:583`
- `libavfilter/af_dialoguenhance.c:175`

`libavfilter/af_astats.c:404` contains a separate `INT64_MIN` negation UB; per FFmpeg policy that is a non-security source-level UB and is out of scope for this report.

## Deduplication

No matching CVE is listed on ffmpeg.org/security.html. The FFmpeg GitHub repository has no published security advisories. There is no upstream commit in November 2026 touching `af_adrc.c`, no fix for this overflow in `avfilter.c`, and no open PR referencing an `adrc` overflow. The vulnerable lines remain in upstream master.

## Reporter

Xinyu.Su  Information Engineering University, Zhengzhou, China
xinyu.su@zut.edu.cn
