# rsync 3.5.2: CVE-2026-119741 mitigation can be bypassed with `blength = 1` (CPU exhaustion of public read-only daemons)

**Reporter:** Xinyu.Su — Information Engineering University, Zhengzhou, China
**Contact:** xinyu.su@zut.edu.cn
**Date:** 2026-11-12
**Classification:** CWE-400 / CWE-407 (unbounded algorithmic work on peer-controlled input)
**Status:** Private disclosure, for maintainer review. No CVE identifier is requested in this report.
**Reporting channel:** `rsync.project@gmail.com` (per rsync `SECURITY.md`, "Reporting a Vulnerability"); GitHub Private Vulnerability Reporting is also acceptable.

---

## 1. Summary

rsync 3.5.2 added a bound in `hash_search()` for `CVE-2026-119741`: after four consecutive weak-checksum collisions, the sender skips forward instead of walking one byte at a time. The bound is gated on `k > 1`, where `k = MIN(len, s->blength)` and `s->blength` is taken directly from the unauthenticated download peer's sum header.

A peer that sets `blength = 1` makes `k == 1`, so the skip can **never** execute. The sender then walks every byte offset of the requested file and, at each offset, scans a hash chain of up to `MAX_CHAIN_LEN` (1024) colliding records. On a stock, non-instrumented, `-O2` build of rsync 3.5.2, a single 1 MiB download from a public read-only module kept the daemon's connection process busy for **16.66 seconds**, versus **0.21 seconds** with the same request using `blength = 704`. Four simultaneous downloads occupied four daemon children in parallel in 1.23 s. The hostile client's own CPU stayed at approximately 0.03 s in every case.

This is a bypass of an existing mitigation on the **current** release, not a report of the already-fixed `CVE-2026-119741` itself.

## 2. Affected versions and environment

| Item | Value |
|---|---|
| rsync version tested | 3.5.2 (protocol 33), released 2026-11-04, current stable |
| Build A | stock `-O2`, **no** sanitizer (`nm` reports 0 `__asan` symbols) |
| Build B | `-O1 -fsanitize=address,undefined` (used for causality checking only) |
| OS | Linux x86_64, 8 logical CPUs |
| Module | `[pub] path = ... ; read only = yes`, no authentication required |
| Sanitizer findings in Build B | 0 ASan reports, 0 UBSan reports, 0 crashes |

Both builds were made from the same unmodified `match.c`. All numbers quoted in §6 are from **Build A (production)**; Build B numbers are labelled explicitly and are provided only to show the patch A/B closure.

## 3. Relationship to CVE-2026-119741 (not a duplicate)

The 3.5.2 advisory describes `CVE-2026-119741` as:

> "a malicious receiver can supply weak checksums which collide with consecutive rolling windows and make the sender calculate a full strong checksum at every byte offset. Repeating this across public daemon connections can exhaust host CPU."

3.5.2 fixed that with `consecutive_false_offsets` plus a forward skip. The upstream regression test `testsuite/hashsearch-collision-skip_test.py` exercises only `BLOCK = 704` (`--block-size=704`). The `k > 1` gate leaves the `k == 1` case unbounded. We therefore believe this is an **incomplete-fix / patch-bypass** issue in 3.5.2, not a duplicate of an already assigned CVE.

We are not requesting a CVE identifier and defer that decision entirely to the maintainers.

## 4. Root cause

`match.c`, `hash_search()` (3.5.2):

```c
k = (int32)MIN(len, (OFF_T)s->blength);
...
if (!matched_block && (done_csum2 || chain_len > MAX_CHAIN_LEN)) {
        if (++consecutive_false_offsets >= 4 && k > 1) {
                OFF_T skip = MIN((OFF_T)(k - 1), end - 1 - offset);
                if (skip > 0) {
                        offset += skip;
                        ...
                }
                consecutive_false_offsets = 3;
        }
}
else if (!matched_block)
        consecutive_false_offsets = 0;
```

`io.c`, `read_sum_head()` accepts `1 <= blength <= MAX_BLOCK_SIZE` from the peer, so `blength = 1` is protocol-legal and `k = 1`.

With `k == 1`:

* the `k > 1` guard is false at every offset, so `consecutive_false_offsets` never produces a skip;
* the loop advances one byte at a time over the whole file (`end = len + 1 - s->sums[s->count-1].len`);
* at every offset, `hash_search()` walks the colliding bucket chain until `chain_len > MAX_CHAIN_LEN`, i.e. up to 1024 iterations, each performing the `sum`/`len` checks and a strong-checksum comparison;
* the 3.5.2 `last_false_sum2` short-circuit does not help when the peer gives every record a **distinct** strong checksum.

`build_hash_table()` indexes records by `SUM2HASH(s->sums[i].sum1)`, so a peer that emits 1024 records with the same weak checksum places all of them in one bucket. For a constant-byte or otherwise repetitive file, the rolling weak checksum is identical at every offset, so every offset hits that bucket. `s->sums[i].len` is derived from `blength`, which the peer also controls, so the `l != s->sums[i].len` filter does not stop the walk either.

The cost is linear in the file size with a large constant factor (up to `MAX_CHAIN_LEN` chain entries per byte), which is precisely the class of work the 3.5.2 skip was intended to bound.

## 5. Attacker model and preconditions

* The attacker is a **download client** of an rsync daemon. No write permission and no authentication are needed for a public read-only module; for a password-protected module, valid credentials would be required.
* The attacker needs a modified rsync client, or a transparent TCP proxy, to emit a crafted `struct sum_struct` header and checksum stream. No daemon-side misconfiguration is needed.
* The daemon must have a file large enough to make the linear walk worthwhile. 1 MiB was sufficient for ~16.7 s of single-core CPU in our environment; the cost scales linearly with file size.
* The attacker does **not** need to complete the download: the CPU is spent in `hash_search()` while the sender scans its own file, before/while tokens are produced.
* Impact is **cross-connection**: each request forks its own daemon child, so N concurrent requests occupy N cores. This matches the "repeating this across public daemon connections can exhaust host CPU" condition in your own `CVE-2026-119741` advisory.

We explicitly note what this is **not**: it is not memory corruption, not an information disclosure, not a path or authentication bypass, and not a DoS confined to the attacker's own connection. It is a CPU-exhaustion issue affecting a public read-only daemon. We understand and accept your published policy that a DoS which does not affect public read-only daemons or is not memory dependent is not treated as a security issue; this report is submitted only because it meets the public-read-only-daemon condition.

## 6. Reproduction and measured evidence

### 6.1 Setup

* One rsync 3.5.2 daemon, `[pub] read only = yes`, `use chroot = no`, `max connections = 16`, no auth.
* A constant-byte file `A * N` in the module (N = 64 KiB / 256 KiB / 1 MiB), and a different basis `B * N` on the receiver so `--no-W` forces the delta algorithm.
* The receiver's `generate_and_send_sums()` is modified to emit, instead of real checksums:
  * `sum.count = 1024`, `sum.blength = B`, `sum.remainder = 0`, `sum.s2length = xfer_sum_len` (16 in this negotiation);
  * for every record, `sum1 = get_checksum1("A" * B, B)` (all identical, one hash bucket);
  * for every record, a distinct 16-byte strong checksum that deliberately does not match the file, defeating `last_false_sum2`.
* The daemon source is **not** modified in any reproduction case.

### 6.2 Production build (`-O2`, no sanitizer) — primary evidence

| Case | File | `blength` | Wall clock | Client CPU (user+sys) |
|---|---|---|---|---|
| Control | 64 KiB | 704 | 0.14 s | 0.03 s |
| Crafted | 64 KiB | 1 | 1.25 s | 0.03 s |
| Crafted | 256 KiB | 1 | 4.38 s | 0.03 s |
| Crafted | 1 MiB | 1 | **16.66 s** | 0.04 s |
| Control | 1 MiB | 704 | **0.21 s** | 0.03 s |
| 4 concurrent crafted downloads | 4 × 64 KiB | 1 | 1.23 s (4 daemon children busy in parallel) | — |

The 64 KiB → 256 KiB → 1 MiB sequence (1.25 → 4.38 → 16.66 s) shows the expected linear growth. At 1 MiB the crafted request costs **~79×** the same request with `blength = 704`. Daemon logs show zero errors, zero aborts and zero signals in all cases.

### 6.3 Causality check (instrumented build, labelled separately)

Build B (`-O1 -fsanitize=address,undefined`), 64 KiB file, 1024 records. CPU attribution was taken per PID from `/proc/<pid>/stat` and each PID's `cmdline`, so daemon children are separated from the client:

| Daemon | `blength` | Daemon child CPU | Client CPU |
|---|---|---|---|
| stock | 1 | **5.78 s** | 0.00 s |
| stock | 704 | 0.01 s | 0.01 s |
| diagnostic-patched | 1 | **0.09 s** | 0.00 s |
| diagnostic-patched | 704 | 0.01 s | 0.01 s |

The diagnostic patch (Build B only, **not** proposed as the final fix) was:

```diff
-			if (++consecutive_false_offsets >= 4 && k > 1) {
-				OFF_T skip = MIN((OFF_T)(k - 1), end - 1 - offset);
+			if (++consecutive_false_offsets >= 4) {
+				OFF_T skip = MIN((OFF_T)MAX(k - 1, 64), end - 1 - offset);
```

That single change reduced the daemon CPU by ~64× and left the `blength = 704` case unchanged, confirming the `k > 1` gate as the cause. 0 ASan / 0 UBSan reports were produced in all four runs; this is not a memory-safety report.

> Note on the two builds: sanitizer instrumentation inflates the inner chain loop by roughly 40× (5.78 s vs 1.25 s for the same 64 KiB case). All impact figures in this advisory therefore use the non-instrumented production build; the instrumented numbers are used only for the patch A/B comparison.

## 7. Suggested fix directions (for maintainer discussion)

1. **Remove the `k > 1` dependency.** Use a skip distance that does not collapse to zero for small block sizes, e.g. `MAX(k - 1, MIN_SKIP)` with a fixed floor, as in the diagnostic patch. Because skipped bytes are emitted as literal data (the same property the current skip relies on), transfer correctness is unaffected; only compression ratio on pathological input may change.
2. **Or bound `blength` at receipt.** `read_sum_head()` currently accepts any `blength >= 1`. A minimum block size (e.g. a few hundred bytes) would remove the degenerate case at the protocol boundary; extremely small blocks are not useful in legitimate transfers because the checksum stream is larger than the data.
3. **Or scale the per-offset chain budget by `k`.** Cap `MAX_CHAIN_LEN` more aggressively when `k` is small, so the per-byte work stays bounded regardless of the peer's block size.

We have not evaluated interoperability effects of (2) and offer these only as starting points; the maintainers know the protocol constraints better than we do. Our diagnostic patch is a mitigation for causality testing, not a proposed upstream patch.

## 8. Impact assessment (for maintainer review)

* **Type:** CPU resource exhaustion on the sender side of a public read-only rsync daemon (CWE-400 / CWE-407).
* **Reachability:** unauthenticated for anonymous read-only modules; requires a modified client or proxy.
* **Amplification:** ~79× on a 1 MiB file in our production measurement, linear in file size, and additive across concurrent connections.
* **Not affected:** confidentiality, integrity of transferred data, authentication, filesystem boundaries, memory safety.
* **Suggested severity:** left to the maintainers. We note it is a DoS only, but one that satisfies the public-read-only-daemon criterion used for `CVE-2026-119741`.

## 9. Scope and limitations of this research

* Tested only on rsync 3.5.2, Linux x86_64, with the module configuration described in §6.1. Other versions and platforms were not tested.
* No CVE identifier has been requested or reserved. No public disclosure has been made and no exploit tooling will be published before coordination.
* The reproduction uses a locally modified client. All work was performed on a privately owned, authorized research host; no third-party service was touched.
* This report contains no memory-corruption claim. All sanitizer runs were clean.

## 10. Disclosure plan

Private report first; we will follow the maintainers' preferred channel and timeline, and will not publish technical details or request a CVE identifier before you have assessed the issue. Please let us know if you consider this out of scope under your security policy — we will accept that determination without further action.

---

### Appendix: files produced during this research (available on request)

* `rsync_r04_chain_skip_bypass.sh` — hostile-receiver build + CPU matrix (instrumented daemon).
* `rsync_r05_patch_ab.sh` — stock vs diagnostic-patched daemon A/B, per-PID CPU attribution.
* `rsync_r05b2_prod_scale.sh` — production-build A/B, file-size scaling, 4-way concurrency.
* `rsync_r04_cpuwatch.py` — `/proc`-based per-PID CPU sampler used for attribution.
* Raw evidence: `evidence.txt` and per-case logs/JSON for each run listed above.
