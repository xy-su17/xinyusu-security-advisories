# FFmpeg af_speechnorm infinite loop on NaN PCM samples

**Date:** 2026-11-17
**Target:** FFmpeg `libavfilter/af_speechnorm.c`, upstream `FFmpeg/FFmpeg` master
**Reporter:** Xinyu.Su — Information Engineering University, Zhengzhou, China (xinyu.su@zut.edu.cn)
**Status:** Reported privately; upstream status not confirmed.

---

<!--
To: ffmpeg-security@ffmpeg.org
Subject: [security] libavfilter/af_speechnorm: infinite loop (hang, unkillable via SIGTERM) on NaN samples in floating-point PCM input
Attachments: speechnorm_nan_hang_poc.wav, speechnorm_fuzzer_min_2054b.bin
-->

# Security report: infinite loop in libavfilter/af_speechnorm on NaN input samples

## 1. Human reviewer

Xinyu.Su (xinyu.su@zut.edu.cn)

## 2. Found by

Xinyu.Su (xinyu.su@zut.edu.cn), Information Engineering University, Zhengzhou, China.
Found by manual root-cause analysis of a testcase produced by a locally fuzzed
libavfilter harness; reproduced and verified by hand with an unmodified ffmpeg
binary.

## 3. Reproducible testcase

End-to-end with an unmodified ffmpeg binary (any build with the speechnorm
filter and the pcm_f32le decoder enabled):

```
ffmpeg -i speechnorm_nan_hang_poc.wav -af speechnorm -f wav out.wav
```

Default filter options. The process never terminates: it prints the normal
transcoding banner, then spins forever in the analysis loop. SIGTERM is not
honored (the infinite loop never reaches a signal check), so the process can
only be stopped with SIGKILL. Verified on the server: still running after
60 seconds (rc=137 under `timeout -k 5 15`).

Trigger condition: any floating-point (pcm_f32le / pcm_f64le) input whose
decoded samples contain a NaN bit pattern (e.g. 0x7FC00000) in a channel
processed by speechnorm. Corrupt PCM float files pass NaN through the decoder
unchanged (the pcm_f32le decoder does not sanitize sample values), so a plain
media-server transcode of an untrusted uploaded file reaches the filter.

A minimal fuzz harness testcase is also attached
(`speechnorm_fuzzer_min_2054b.bin`, 2054 bytes): locally the hang reproduces
deterministically in two consecutive runs (both killed by a 12-second timeout
with zero output).

## 4. Source identification

FFmpeg commit 5d5a38a7 (FFmpeg 8.0.git, snapshot dated 2026-10-29).

## 5. Stack trace

The hang is a busy loop, not a crash. Sampled backtrace of the spinning
process (gdb attach, ASAN build):

```
#0  __sanitizer_cov_trace_cmp8 ()
#1  analyze_channel_flt (ctx=..., cc=..., srcp=..., nb_samples=...)
        at libavfilter/af_speechnorm.c:312   (ANALYZE_CHANNEL macro, outer "while (n < nb_samples)" loop)
#2  filter_frame (ctx=...)      at libavfilter/af_speechnorm.c:469
#3  activate (ctx=...)          at libavfilter/af_speechnorm.c:493
#4  ff_filter_activate (filter=...)      at libavfilter/avfilter.c:1468
#5  get_frame_internal (ctx=...)         at libavfilter/buffersink.c:122
```

Note: because the process hangs, the trace is from attaching a debugger to
the live spinning process (same location on every sample).

## 6. Root cause analysis (verified)

In `ANALYZE_CHANNEL` (libavfilter/af_speechnorm.c), the per-channel
zero-crossing state machine processes samples with:

```c
if ((cc->state != (src[n] >= zero)) || (pi[pi_end].size > max_period)) { ... }
...
if (cc->state) {
    while (src[n] >= zero) { ...; n++; if (n >= nb_samples) break; }
} else {
    while (src[n] < zero)  { ...; n++; if (n >= nb_samples) break; }
}
```

For a NaN sample both comparisons are false: `NaN >= 0.0` is false and
`NaN < 0.0` is false. When `cc->state == 0` (negative run) and `src[n]` is
NaN:

- the state-flip condition `cc->state != (src[n] >= zero)` is false
  (`0 != 0`), so no state change and no item flush;
- the active inner loop is `while (src[n] < zero)`, which consumes nothing.

Neither `n` nor the state changes, and the outer `while (n < nb_samples)`
spins forever at the same index. (When `cc->state == 1`, the state-flip fires
once, sets state to 0, and the loop then stalls exactly as above.)

The analysis loop is called from `filter_frame()` (af_speechnorm.c:469) on
every queued input frame, so the filter never produces output and never
reaches the EOF path.

Impact: availability. The worker thread (and the whole CLI process, since
`ffmpeg` runs the graph on the main thread here) hangs permanently. The
hang is not interruptible by SIGTERM — ffmpeg's graceful-termination flag
is never checked inside the infinite loop — which also prevents orderly
shutdown by process supervisors. CPU is consumed continuously. In a media
server scenario (transcoding untrusted uploaded PCM float files with
speechnorm in the graph), a single uploaded file wedges a worker.

This is distinct from issue #25434 ("af_speechnorm: negative zero (-0.0)
input makes the output NaN"), which concerns a wrong-output defect on -0.0
input; this report concerns an unbounded loop on NaN input with no output
produced at all. The two share the same state machine but not the same
failure mode.

## 7. Suspected introducing commit

Not determined. The state-machine loop structure is the filter's original
design; `git log` on libavfilter/af_speechnorm.c shows no recent related
change.

## 8. Input-generating script

```python
import struct
sr = 44100
n  = sr  # 1 second
data = struct.pack("<I", 0x7FC00000) * n      # quiet NaN, little-endian f32
hdr = (b"RIFF" + struct.pack("<I", 36 + len(data)) + b"WAVEfmt "
       + struct.pack("<IHHIIHH", 16, 3, 1, sr, sr * 4, 4, 32)
       + b"data" + struct.pack("<I", len(data)))
open("speechnorm_nan_hang_poc.wav", "wb").write(hdr + data)
```

## 9. Fix suggestions

Not included.

## 10. Related identifiers

No CVE assigned yet. CWE-835 (loop with unreachable exit condition /
infinite loop). Suggested CVSS v3.1 base score: 7.5
(AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H).

Duplication check performed 2026-11-17: no issue on code.ffmpeg.org reports
a speechnorm hang or an infinite loop (only #25434, which is a different
output-NaN defect on -0.0 input, described above). The publicly visible
"avfilter fixes" PR series by michaelni (#26121 highbitdepth, #26081
runtime-commands) does not touch af_speechnorm.
