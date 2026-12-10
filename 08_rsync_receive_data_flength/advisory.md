# rsync receive_data() peer-controlled checksum length has no upper bound

**Date:** 2026-11-11
**Target:** rsync 3.5.2 and current upstream `master`, `receiver.c:receive_data()`
**Reporter:** Xinyu.Su — Information Engineering University, Zhengzhou, China (xinyu.su@zut.edu.cn)
**Status:** Reported privately; upstream classified this as resource exhaustion rather than a security defect; CVE request withdrawn.

---

**Original draft id:** R-01 (2026-11-09)
**Vendor:** RsyncProject (rsync)
**Component:** receiver / delta transfer (`receiver.c`, `io.c`)
**Researcher:** _to be filled in by submitter_
**Disclosure channel:** rsync-security mailing list / GitHub Private Vulnerability Reporting

---

## 1. Summary

`rsync` 3.5.2 and current upstream `master` accept a checksum ("sum") header from
the peer in which every individual field passes validation, but the derived value
`sum.flength = sum.count * sum.blength` is used **without any upper bound** as the
termination bound of a checksumming loop in `receive_data()`. On 64-bit builds a
malicious peer can therefore drive the receiving process into a practically
unbounded loop of `map_ptr()` + `sum_update()` calls, consuming 100% of a CPU core
and, when `--max-alloc=0` is negotiated, continuously growing resident memory.

The sender-side equivalent path (`match.c`) **already contains the missing clamp**,
including a comment that explicitly names a "hostile or confused peer". The
receiver-side path was not updated.

This is a **resource-exhaustion (DoS) issue, not memory corruption and not RCE**.
No ASan or UBSan finding was produced in any experiment.

---

## 2. Affected versions

| Item | Value |
|---|---|
| Confirmed affected | rsync **3.5.2** (released 2026-11-04), protocol 33 |
| Confirmed affected | upstream **`master`** as of 2026-11-09 (`receiver.c` byte-identical to 3.5.2 in `receive_data()`) |
| Build | Linux x86-64, 64-bit `OFF_T`, clang 18.1.3 with ASan+UBSan |
| Version range | Not determined — maintainers should identify the introducing commit |

`match.c`, `io.c`, `options.c` on `master` were also diffed against 3.5.2: **no
differences**. The missing clamp is therefore present in the latest unreleased
code, not an already-fixed issue.

---

## 3. Root cause

### 3.1 The unbounded loop — `receiver.c:509-544`

```c
read_sum_head(f_in, &sum);

if (fd_r >= 0 && size_r > 0) {
        int32 read_size = MAX(sum.blength * 2, 16*1024);
        mapbuf = map_file(fd_r, size_r, read_size, sum.blength);
} else
        mapbuf = NULL;

sum_init(xfer_sum_nni, checksum_seed);

if (append_mode > 0) {
        OFF_T j;
        sum.flength = (OFF_T)sum.count * sum.blength;      /* <-- unbounded */
        if (sum.remainder)
                sum.flength -= sum.blength - sum.remainder;
        if (append_mode == 2 && mapbuf) {
                for (j = CHUNK_SIZE; j < sum.flength; j += CHUNK_SIZE) {
                        if (INFO_GTE(PROGRESS, 1))
                                show_progress(offset, total_size);
                        sum_update(map_ptr(mapbuf, offset, CHUNK_SIZE),
                                   CHUNK_SIZE);
                        offset = j;
                }
                ...
        }
        offset = sum.flength;
        ...
}
```

`CHUNK_SIZE` is 32 KiB (`rsync.h:159`). With `count = INT32_MAX` and
`blength = MAX_BLOCK_SIZE = 131072`, `flength ≈ 2^48`, i.e. about **8.6 billion
iterations**. Each iteration performs an `lseek`, a `read` past EOF, a 32 KiB
`memset` and a rolling/strong checksum update.

### 3.2 Every input field is individually legal — `io.c:2240-2299`

`read_sum_head()` rejects negative `count`, `blength > MAX_BLOCK_SIZE`,
`blength == 0` when `count != 0`, out-of-range `s2length` and `remainder`, and
performs two `SIZE_MAX`-division overflow checks on `count`. It also contains an
explicit product-overflow guard:

```c
#if SIZEOF_CAPITAL_OFF_T < 8
        if (sum->blength > 0 && sum->count > MAX_INT32 / sum->blength) {
                rprintf(FERROR, "checksum count*blength overflows OFF_T [%s]\n", ...);
                exit_cleanup(RERR_PROTOCOL);
        }
#endif
```

**On 64-bit `OFF_T` builds this guard is compiled out and nothing bounds the
product.** The checks validate the fields; they do not validate the *derived
length* against the basis file that actually exists on disk.

### 3.3 The missing counterpart — `match.c:441-449` (sender side)

```c
if (append_mode > 0) {
        if (s->flength > len) {
                /* A hostile or confused peer can claim a verified-prefix
                 * length that exceeds what we have on disk -- including
                 * for an empty local file, where buf is NULL and the
                 * map_ptr() calls below would dereference it.  Clamp to
                 * what we can actually read. */
                s->flength = len;
        }
```

The same threat model is already handled on the sender; the receiver was missed.

---

## 4. Attacker model and preconditions

* The attacker is the rsync **peer acting as sender** — either a client pushing
  to a writable daemon module (`read only = no`), or a malicious rsync server
  serving a client that pulls.
* **No victim-side opt-in is required.** `--append-verify` on the client sets
  `append_mode = 2`; `server_options()` (`options.c:3200-3203`) forwards two
  `--append` arguments, and the daemon's `OPT_APPEND` handler
  (`options.c:1871-1876`) increments `append_mode` to 2 under `am_server`.
  The attacker unilaterally negotiates the vulnerable mode.
* The receiver needs a **non-empty basis file** for the transferred name so that
  `mapbuf != NULL` (`receiver.c:512-518`). An attacker can create one with a
  first, entirely normal transfer to a writable module, then attack on the
  second transfer. Many daemons already contain such files.
* Authentication depends on module configuration (`auth users`). Unauthenticated
  writable modules are common on internal mirrors.

---

## 5. Wire format of the crafted header

`write_sum_head()` (`io.c:2302-2314`) emits four little-endian 32-bit integers
via `write_int()` → `SIVALu()` (`byteorder.h`), in this exact order:

| Offset | Field | Crafted value |
|---:|---|---|
| 0 | `count` | `2147483647` (`0x7fffffff`) |
| 4 | `blength` | `131072` (`0x00020000`, `MAX_BLOCK_SIZE` for protocol >= 30) |
| 8 | `s2length` | `2` (present when `protocol_version >= 27`) |
| 12 | `remainder` | `0` |

```text
ff ff ff 7f  00 00 02 00  02 00 00 00  00 00 00 00
```

All four values pass `read_sum_head()` validation. The defect is purely in how
the *derived* `flength` is used.

---

## 6. Reproduction and measured evidence

All experiments used an **unmodified** receiver binary (stock 3.5.2 source built
with ASan+UBSan). Only the attacker side was instrumented: `sender.c`'s
`write_sum_head(f_xfer, s)` call was replaced with a copy of `struct sum_struct`
carrying the crafted `count`/`blength`, so the emitted bytes are exactly those in
§5. Fixture: 1 MiB source, 512 KiB non-empty basis on the receiver, loopback
daemon on `127.0.0.1`.

Scripts: `poc/rsync_r01_final.sh`, `poc/rsync_r01_bypass.sh`,
`poc/rsync_r01_poc.sh`, and the independent **wire-level** reproducer
`poc/rsync_r01_wire_poc.py` (§6.4). Raw evidence:
`/root/vulnresearch/poc/rsync_r01/evidence_final.txt`,
`evidence_bypass.txt`, and `/tmp/rsync_wire_poc/case_*/evidence.txt`.

### 6.1 Four controlled experiments

| Case | Condition | Exit | Wall time | Peak CPU | Peak RSS |
|---|---|---:|---:|---:|---:|
| A | normal sum header, unpatched daemon | 0 | **0.09 s** | 0% | 15 MB |
| B | crafted header, **default** `--max-alloc=1 GiB` | 22 | 4.64 s | 100% | 19 MB |
| C | crafted header + `--max-alloc=0`, unpatched daemon | 137 (timeout kill) | 16.00 s (still running) | **100%** | **2,111,292 KB (2.01 GiB)** |
| D | crafted header + `--max-alloc=0`, **patched** daemon | 0 | **0.09 s** | 0% | 16 MB |

* **B** ended only because `map_ptr()` eventually computed an oversized `int32`
  window and the unrelated `--max-alloc` backstop aborted at `fileio.c:366`
  (`exceeded --max-alloc=1073741824`). That is an incidental mitigation, not a
  validation of the peer's length.
* **C** is a single connection that never terminates on its own. `gdb` on the
  receiver worker showed `sum.flength = 281474976579584`, `j = 2148073472`,
  `offset = 2148040704`, with the stack in
  `map_ptr() -> receive_data() receiver.c:533`.
* **D** applies the 5-line patch in §7 — the attack disappears completely.

### 6.2 The issue is reachable with **default configuration, no client options**

Sweep with the default `--max-alloc=1 GiB` and no special client flags:

| `count` | `flength` | loop iterations | Wall time | Peak CPU | `--max-alloc` error |
|---:|---:|---:|---:|---:|---:|
| 1024 | 128 MiB | 4,096 | 0.91 s | 100% | no |
| 8192 | 1 GiB | 32,768 | 5.31 s | 100% | no |
| 12288 | 1.5 GiB | 49,152 | 7.99 s | 100% | no |
| **16384** | **2 GiB** | **65,536** | **10.41 s** | **100%** | **no** |
| 20480 | 2.5 GiB | — | 4.62 s | 100% | yes (incidental) |
| 32768+ | >= 4 GiB | — | 4.61 s | 100% | yes (incidental) |

So a single 16-byte header pins a daemon worker at 100% CPU for >10 seconds with
no error and no special options. Repeated connections, or multiple files in one
transfer, make the exhaustion continuous. `--max-alloc=0` (legal since 3.5.1,
where it means `SIZE_ARG_MAX` rather than "disabled") merely upgrades this to an
unbounded single-connection loop with memory growth.

### 6.3 Sanitizer results

All cases: **0 AddressSanitizer errors, 0 UBSan runtime errors.** `map_ptr()`
returns a zero-filled window when the offset is past EOF; there is no
out-of-bounds access. This finding must not be described as memory corruption.

### 6.4 Independent wire-level reproduction with two STOCK binaries

The §6.1–6.3 experiments instrument the sender to emit the crafted header.
To remove that caveat, `poc/rsync_r01_wire_poc.py` performs the attack **on the
wire only**: both the rsync client and the rsync daemon are completely
unmodified stock 3.5.2 binaries, and a small transparent TCP proxy between
them rewrites exactly one 16-byte `write_sum_head()` record. Everything else is
byte-for-byte pass-through. Fixture: 1 MiB source, 512 KiB basis, default
`--max-alloc`, no special client options.

The proxy identifies the record by requiring the derived
`flength = count*blength - (blength - remainder)` to equal the basis size, which
makes accidental matches in the file-list/checksum stream implausible:

| | `count` | `blength` | `s2length` | `remainder` | raw little-endian bytes |
|---|---:|---:|---:|---:|---|
| Observed stock header | 729 | 720 | 2 | 128 | `d9020000 d0020000 02000000 80000000` |
| **Rewritten on the wire** | **16384** | **131072** | 2 | **0** | `00400000 00000200 02000000 00000000` |

| Run | Client RC | Wall time | Peak CPU | Samples >= 90% CPU |
|---|---:|---:|---:|---:|
| Control (bytes untouched) | 0 | **1.69 s** | 1.9% | **0 / 4** |
| **Rewritten header** | 0 | **12.27 s** | **100.0%** | **9 / 24** |

`ps %CPU` is a lifetime average, so the tail of the 12-second run decays
(66% → 47%) while the worker is still spinning; the 100% peak and the 9
high-CPU samples are the meaningful signal. Full CPU/RSS timelines, the
candidate-header list and both client outputs are in
`/tmp/rsync_wire_poc/case_{control,patched}/evidence.txt`.

This shows the malicious value is **purely a wire-level peer choice**: no
cooperation from, or modification of, either rsync binary is required.

---

## 7. Proposed fix (verified)

```diff
--- a/receiver.c
+++ b/receiver.c
@@ -526,6 +526,11 @@
 		sum.flength = (OFF_T)sum.count * sum.blength;
 		if (sum.remainder)
 			sum.flength -= sum.blength - sum.remainder;
+		/* Mirror the sender-side clamp in match.c: a hostile peer must
+		 * not be able to claim a verified prefix longer than the basis
+		 * file we actually have on disk. */
+		if (sum.flength > size_r)
+			sum.flength = size_r;
 		if (append_mode == 2 && mapbuf) {
 			for (j = CHUNK_SIZE; j < sum.flength; j += CHUNK_SIZE) {
```

Applying exactly this to the receiver build produced **case D**: 0.09 s, 0% CPU,
normal completion with the same crafted header. Suggested additional hardening:

* reject `sum.count * sum.blength > size_r` in `read_sum_head()` on all
  `OFF_T` widths, not only 32-bit ones;
* consider refusing a peer-forwarded `--max-alloc=0` on daemons, or documenting
  that it removes the last backstop for peer-controlled lengths;
* bound `sum_update()` work in the append-verify prefix loop independently.

---

## 8. Deduplication against already-fixed issues

Checked against `NEWS.md` on upstream `master` (3.5.2 section, the 3.5.0 list of
33 security fixes, and the 3.4.x CVE lists) and against `master` source:

| Existing issue | Why it is different |
|---|---|
| **CVE-2026-53792** | Sender-side rolling-match arithmetic with `blength == 0`; fixed by rejecting zero block length in `read_sum_head()`. R-01 uses a **legal, maximal** `blength` and affects the **receiver** loop. |
| **CVE-2026-53794** | `--max-alloc=0` disabled the per-allocation cap and could be forwarded; fixed by rejecting 0. In 3.5.1, `0` was deliberately restored as `SIZE_ARG_MAX`. R-01 does **not** report `--max-alloc=0` itself — §6.2 shows the defect is reachable with the default setting and no options at all. |
| **CVE-2026-119741 / CVE-2026-70453** | Quadratic CPU exhaustion in `hash_search()` from colliding weak checksums, on the **sender**, bounded by a chain-walk limit. Different function, different input, different fix. |
| **CVE-2026-43620** | OOB read / SIGSEGV in `recv_files()` from a crafted file list. Different function and different impact. |
| **CVE-2024-12084 family** | Heap allocation size from checksum header. `read_sum_head()` now has `SIZE_MAX` division guards; R-01 never triggers a large allocation from `count` directly. |
| 3.5.2 bug fixes | `--append`/`--inplace` double-write, checksum invalidation OOB write, deletion-message stack overflow — none touches `receive_data()`'s `flength`. |

Upstream `master` `receiver.c`, `match.c`, `io.c`, `options.c` were fetched and
diffed: `receive_data()` is unchanged and still has no clamp. **This is not an
already-fixed issue.**

---

## 9. Suggested CVE metadata (for CNA review)

| Field | Suggested value |
|---|---|
| Title | rsync `receive_data()` unbounded loop on peer-controlled checksum length |
| CWE | **CWE-834** (Excessive Iteration); secondary CWE-770, CWE-400 |
| Impact | Remote CPU exhaustion; with `--max-alloc=0`, additional memory exhaustion. **No confidentiality or integrity impact, no memory corruption, no RCE.** |
| CVSS v3.1 (unauthenticated writable module) | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` → **7.5 HIGH** |
| CVSS v3.1 (module with `auth users`) | `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` → **6.5 MEDIUM** |
| Attack vector | Network, rsync daemon protocol (or malicious rsync server) |
| Known workarounds | `read only = yes` (no writable module); `refuse options = append` where supported; `auth users`; per-connection CPU/`max connections` limits |

The submitter should confirm the introducing version and the authentication
assumptions with the maintainers before finalising the vector.

---

## 10. Disclosure plan

1. Send this report privately to the rsync security contact (or GitHub PVR) with
   the four-case evidence, the crafted 16-byte header, and the verified patch.
2. Request a CVE ID from the appropriate CNA (VulnCheck assigned the 3.5.0
   rsync IDs; GitHub CNA is another route). Do **not** self-publish an ID.
3. Agree a coordinated disclosure date (default 90 days) and publish only with
   the patched release.
4. Do not describe this as RCE or memory corruption; do not publish the PoC
   before a fix is available.

---

## 11. Scope and limitations of this research

* All work was performed on a single authorised research host against locally
  built open-source binaries. No external host or third-party service was
  scanned, probed or attacked.
* Two independent reproducers are provided. `poc/rsync_r01_final.sh`
  instruments the **sender** to emit the crafted header while the receiver is
  unmodified stock 3.5.2. `poc/rsync_r01_wire_poc.py` (§6.4) goes further:
  **both** peers are entirely stock binaries and a transparent TCP proxy
  rewrites only the 16-byte sum header on the wire — no rsync source is
  modified in that PoC. A full standalone reimplementation of the rsync
  handshake is still not included; the exact 16 bytes and their position in
  `write_sum_head()` are given in §5.
* The measured CPU/RSS numbers are from an 8-core Ubuntu 24.04 host with a
  512 KiB basis file; absolute timings will vary, the unbounded-loop property
  will not.
