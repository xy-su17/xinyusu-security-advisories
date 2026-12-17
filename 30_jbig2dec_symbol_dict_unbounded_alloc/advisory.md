# Artifex jbig2dec — unchecked `SDNUMNEWSYMS` in JBIG2 symbol dictionary triggers multi-GB allocation and OOM (CWE-789 / CWE-400)

**Date:** 2026-12-14
**Target:** jbig2dec 0.20 (2023-09 release) and master (2026-10-13 commit `27817ff`), `jbig2_symbol_dict.c` (`jbig2_decode_symbol_dict()` / `jbig2_sd_new()`)
**Reporter:** Xinyu.Su — Information Engineering University, Zhengzhou, China (xinyu.su@zut.edu.cn)
**Status:** Reported to Artifex Bugzilla as issue 710241 on 2026-12-14. A maintainer patch (attachment 29307, `JBIG2_MAX_DICT_SYMBOLS 65535`) was posted on 2026-12-15 and regression-tested against both PoCs; not yet in a release at the time of writing. No matching CVE found; distinct from CVE-2026-38076.

---

## 1. Summary

The JBIG2 symbol dictionary segment header field `SDNUMNEWSYMS` is a 32-bit unsigned integer read directly from the input stream with **no upper bound check**. It is used before decoding to size allocations:

| Location (master) | Code | Allocation for `SDNUMNEWSYMS = 0xB1000001` |
|---|---|---|
| `jbig2_symbol_dict.c:299` | `SDNEWSYMWIDTHS = jbig2_new(ctx, uint32_t, params->SDNUMNEWSYMS)` | 11,878,268,932 B ≈ **11.1 GB** |
| `jbig2_symbol_dict.c:364` | `jbig2_sd_new(ctx, SDNUMNEWSYMS)` → `glyphs = jbig2_new(Jbig2Image *, n)` | 23,756,537,864 B ≈ **22.1 GB** |
| `jbig2_sd_new` | `memset(glyphs, 0, n * sizeof(ptr))` | actually touches the memory above |

`memset` is what drives RSS. A **599-byte** JBIG2 stream makes the host process request 11.8 GB + 23.8 GB; measured **peak RSS 11.0 GB** and SIGKILL from the OOM killer after 27.6 s. On 0.20, a 54-byte variant reaches the same line with a 3.2 GB request (ASan evidence). The vulnerable code is byte-identical between 0.20 and master.

---

## 2. Affected component

| Item | Value |
|---|---|
| Product | Artifex jbig2dec (also bundled in Ghostscript) |
| Versions | 0.20 (latest release) and master (`27817ff`, 2026-10-13) |
| Function | `jbig2_decode_symbol_dict()` → `jbig2_sd_new()` in `jbig2_symbol_dict.c` |
| Fault lines | master `jbig2_symbol_dict.c:1019` (field read), `:299` and `:364` (allocations), `:113` (`memset`); 0.20 corresponding lines offset by 10 |
| Weakness | CWE-789 (Memory Allocation with Excessive Size Value), CWE-400 (Uncontrolled Resource Consumption) |

---

## 3. Root cause

Field source (master `jbig2_symbol_dict.c:1019`; 0.20 line 1008):

```c
if (offset + 8 > segment->data_length)
    goto too_short;
params.SDNUMEXSYMS = jbig2_get_uint32(segment_data + offset);
params.SDNUMNEWSYMS = jbig2_get_uint32(segment_data + offset + 4);   /* no bound check */
```

Allocation (master `:299`, SDHUFF && !SDREFAGG branch):

```c
SDNEWSYMWIDTHS = jbig2_new(ctx, uint32_t, params->SDNUMNEWSYMS);
```

`jbig2_new` expands to `jbig2_alloc(ctx->allocator, sizeof(t), num)`; `jbig2_alloc` allocates without comparing `num` against any bound derived from the actual file/segment size. Although the format allows `SDNUMNEWSYMS` up to 2³²−1, a legitimate stream cannot supply that many symbols; the decoding loop (`while (NSYMSDECODED < SDNUMNEWSYMS)`) only exits on insufficient data later, while the allocation happens before the loop. `jbig2_sd_new()` additionally `memset`s the pointer array, so Linux overcommit does not save the process from real RSS growth.

---

## 4. Proof of concept and measurements

Environment: Ubuntu 24.04 x86-64, clang 18, plain `-O2` build (`pocs/runner.c` / `pocs/harness.c`), no ulimit.

| Version | Input | Size | Allocation request | Peak RSS | Result |
|---|---|---:|---:|---:|---|
| master `27817ff` | `poc_master_599b.jbig2` | 599 B | 11,878,268,932 B + 23,756,537,864 B | **11,526,272 KB (11.0 GB)** | SIGKILL after 27.6 s |
| 0.20 | `poc_020_54b.jbig2` | 54 B | 3,221,227,456 B (805,306,864 × 4) | 24 MB without sanitizer (allocation not faulted in); ASan reports out-of-memory | decoding ends with `page has no image` (no sanitizer) |
| Ghostscript 10.02.1 + libjbig2dec 0.20 | `poc_020_54b.pdf` | 733 B | same 805,306,864 × 4 | 24 MB | gs allocator rejects request: `failed to allocate symbol widths (805306864)`, image decoding aborted |

Amplification: 11.0 GB / 599 B ≈ 1.97×10⁷; 3.2 GB request / 54 B ≈ 6.0×10⁷ (requested, not RSS). The two samples each reach the point on one version (fuzz artifacts of master and 0.20; the path depends on upper parser state) but hit the same code line.

ASan stack (0.20, line 289 = master 299):

```
==ERROR: libFuzzer: out-of-memory (malloc(3221227456))
    #8 jbig2_decode_symbol_dict  jbig2_symbol_dict.c:289:30
    #9 jbig2_symbol_dictionary   jbig2_symbol_dict.c:1062:31
   #10 jbig2_data_in             jbig2.c:412:20
```

The archive also includes `poc_master_599b.pdf` (1280 B) and `poc_020_54b.pdf` (733 B) as PDF wrappers for the Ghostscript path.

---

## 5. Impact

jbig2dec is the standard decoder for JBIG2-encoded scanned pages (fax-coded binary scans) inside PDF:

- **jbig2dec CLI / library with the default allocator**: allocates without limit → OOM kill of the host process. This is the primary target.
- **Ghostscript**: bundled jbig2dec, reachable when processing an untrusted PDF, but gs installs its own allocator that rejects the oversized request — decoding aborts and page rendering fails (measured peak 24 MB); the process is not OOM-killed.
- **poppler**: optional compile-time dependency; not verified whether it passes its own allocator — scope wording: "callers using the default allocator".
- **MuPDF / pdfium**: use their own JBIG2 implementations; not affected.
- **RAG / document-ingestion pipelines** that parse untrusted PDFs in-process with the default allocator can have a worker killed by one small PDF.

**CVSS 3.1:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` = **7.5 (High)** (CWE-789 / CWE-400)

---

## 6. Fix

Add a sanity check immediately after reading the fields and before any allocation. Minimal change:

```c
/* segment data length is a hard upper bound on the symbol count */
if (params.SDNUMNEWSYMS > segment->data_length)
    goto too_short;
```

More robust: centralize allocation limits in `jbig2_sd_new` / `jbig2_new`: check `num > SIZE_MAX / sizeof(*ptr)` and cap single (e.g. 256 MiB) and cumulative allocations, returning `JBIG2_SEVERITY_FATAL` instead of requesting gigabytes.

The maintainer's patch (Bugzilla attachment 29307, 2026-12-15) defines `JBIG2_MAX_DICT_SYMBOLS 65535U`, rejects `SDNUMNEWSYMS`/`SDNUMEXSYMS` above 65535 with `JBIG2_SEVERITY_FATAL`, changes the `jbig2_sd_cat` running-total check to `JBIG2_MAX_DICT_SYMBOLS - symbols`, and adds a check for `SDNUMEXSYMS > SDNUMINSYMS + SDNUMNEWSYMS`. Local regression against master with the same changes: both PoCs are rejected cleanly (`symbol dictionary exceeds limit of 65535 symbols ...`) and return without allocating.

---

## 7. Deduplication and disclosure notes

- **CVE-2026-38076** covers `jbig2_arith_iaid_ctx_new()` / `jbig2_arith_iaid_decode()` via the `SBSYMCODELEN` field (signed integer overflow → small allocation + OOB write), fixed in July 2026 (commit `cc37d093...`). It is a different function, field, and mechanism; this issue reproduces on code after that fix.
- USN-9587-1, DSA-6488-1 and DLA-4779-1 cover CVE-2017-9216, CVE-2020-12268 and CVE-2026-38076 only; they do not cover this issue.
- No public report of the same `SDNUMNEWSYMS` unbounded allocation was found on 2026-12-14.
- Upstream channel: jbig2dec's README points to Ghostscript Bugzilla `Security - Other` (bugs.ghostscript.com), issue 710241.
