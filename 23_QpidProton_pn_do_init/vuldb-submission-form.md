# VulDB 提交表单 — R98 / R99 填写文本

> 使用说明：登录 `https://vuldb.com` → `ENTRIES → ADD`（或 `https://vuldb.com/?id.add`）→ 用英语粘贴下列字段。
> 若该漏洞尚无 CVE 且不属于其他 CNA 范围，**勾选 "Request CVE"**。
> 提交后处于 embargo，只有被接受后才公开。

---

# 一、R98 — Apache Qpid Proton SASL-INIT NULL pointer dereference

## Vendor
Apache Software Foundation

## Product
Qpid Proton (C library, `libqpid-proton-core`)

## Affected versions
`0.41.1` and current upstream `main` (verified 2026-12-08)

## Vulnerability class
CWE-476 NULL Pointer Dereference (secondary: CWE-20 Improper Input Validation)

## Title
Apache Qpid Proton 0.41.1 - NULL Pointer Dereference in SASL-INIT Handling (`pn_do_init` / `pni_wrap_server_start`)

## CVSS v3.1
`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` → **7.5 HIGH**

## Summary (paste into Description)
A remote, unauthenticated peer can crash an AMQP 1.0 server built on Qpid Proton by sending a single malformed SASL-INIT frame of 29 bytes.

`pn_do_init()` (c/src/sasl/sasl.c:915-926) calls `pn_amqp_decode_sasl_init()` and ignores its result. When the SASL-INIT container declares a `list8`/`list32` byte size smaller than its actual content, the generated decoder cannot read the mechanism field and leaves it zeroed. `pn_stringn(NULL, 0)` then produces a string object whose size is `PNI_NULL_SIZE`, and `pn_string_get()` returns NULL.

That NULL is passed to `pni_wrap_server_start()` (c/src/sasl/cyrus_sasl.c:466-483), where the first condition `if (!in_bytes && strcmp(mech_selected, "ANONYMOUS")==0)` dereferences it. The result is a SIGSEGV on address 0x0.

The missing guard is localised: the sibling call sites at sasl.c:545 and sasl.c:559 already check `selected_mechanism` for NULL. Only `pn_do_init()` omits the check.

## Reproduction
1. Build Qpid Proton 0.41.1 with `clang -fsanitize=address,fuzzer-no-link -g -O1`.
2. Create a server-side transport: `pn_transport()` + `pn_transport_set_server()` + `pn_transport_bind()`.
3. Feed the following 29-byte frame to `pn_transport_input()`:
   `414d5150030100000000001502008000005341c00701a305504c41494e`
   (SASL header, descriptor 0x41 = amqp:sasl-init:list, list8 size **0x07** instead of the correct 0x08, symbol8 "PLAIN")
4. ASan reports:
   `ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000`
   `#0 strcmp / #1 pni_wrap_server_start cyrus_sasl.c:483 / #2 cyrus_sasl_process_init / #3 pni_sasl_impl_process_init / #4 pn_do_init sasl.c:926`

**Controlled A/B:** list8 size 0x07 crashes; size 0x08 (correct) executes normally. Of 12 malformed container-size variants, 10 crash on the unfixed build and 0 on a patched build. All 48 historical fuzzer artifacts share this single fault site.

## Root cause
The decoder result is unchecked, so a failed mechanism parse propagates a NULL string into a `strcmp()` call with no NULL guard in `pni_wrap_server_start()`.

## Impact
Remote unauthenticated denial of service against any AMQP server using Qpid Proton with SASL enabled. The trigger is a single frame processed before any credential is examined. No memory corruption, information disclosure or code execution was observed.

## Proposed fix (verified)
In `pn_do_init()` after `pn_amqp_decode_sasl_init()`:

```c
if (mech.start == NULL || mech.size == 0) {
    pnx_sasl_error(transport, "Malformed sasl-init mechanism", "amqp:decode-error");
    sasl->outcome = PN_SASL_AUTH;
    pnx_sasl_set_desired_state(transport, SASL_POSTED_OUTCOME);
    return 0;
}
```

With this patch all 12 variants and all 48 artifacts execute normally, and legitimate SASL negotiation (symbol and string encodings) is unaffected; a 1.62M-execution regression fuzz produced 0 ASan reports.

## References
- https://github.com/apache/qpid-proton/blob/main/c/src/sasl/sasl.c (lines 912-926)
- https://github.com/apache/qpid-proton/blob/main/c/src/sasl/cyrus_sasl.c (lines 466-483)
- https://github.com/xy-su17/xinyusu-security-advisories/tree/numbered-layout-v1/23_QpidProton_pn_do_init

## Vendor communication
Not yet reported. Coordinated disclosure to `security@apache.org` is being prepared; VulDB is asked to treat this as embargoed.

## Notes for moderator
- No CVE assigned; NVD has no `qpid-proton` entry matching SASL-INIT decoding.
- Upstream `main` is confirmed unpatched (byte-identical `pn_do_init()`).
- Apache is a CNA; if its scope takes priority, VulDB should coordinate/transfer per policy.

### Distinction from the existing SASL CVEs (deduplication)

Apache published several Qpid Proton C advisories on 2026-10-29, all affecting
versions **through 0.40.0** and fixed in 0.41.1. This report was reproduced on
**0.41.1 itself**, i.e. after those fixes, and is therefore not a duplicate:

| CVE | Root cause | Relation to this report |
|---|---|---|
| CVE-2026-114230 | AMQP frames dispatched as SASL frames → authentication bypass (CWE-305). Fix commit `0ec4d39707` adds a `desired_state` check at the entry of the five `pn_do_*` handlers. | **Different defect.** 0.41.1 already contains `0ec4d39707` (verified: `sasl.c:910` has the state check). The state check is *satisfied* in our reproduction — gdb shows `desired_state == SASL_POSTED_MECHANISMS`, reached by the ordinary server-side handshake that any connecting client triggers. The crash occurs *after* the state check passes, inside the decoder-result handling. The impact here is a crash, not an authentication bypass. |
| CVE-2026-105042 | Unbounded recursion in `pn_message_body()` → stack overflow. | Unrelated function (`pn_message_body`, not SASL). |
| CVE-2026-115942 / CVE-2026-105031 | TLS wildcard certificate read overflow; OpenSSL trust-anchor handling. | Unrelated subsystem (TLS). |

In short: the state validation of CVE-2026-114230 is present and effective; it
does not prevent a malformed SASL-INIT from producing a NULL mechanism pointer,
because that failure happens after the state check.


---

# 二、R99 — HTSlib 1.24 bgzf index count truncation

> ⚠️ **此项已有 CVE-2026-116742**。不要申请新编号。
> 提交用途：作为独立复现与根因补充材料（References 指向原 CVE），或直接**不提交**。
> 若仍要提交，请取消勾选 "Request CVE"，并在备注中说明这是既有 CVE 的补充信息。

## Vendor
HTSlib project (samtools/htslib)

## Product
HTSlib

## Affected versions
`1.24` (fixed in 1.25 / 1.24.1; back-ported to 1.23.3, 1.22.4, 1.21.3)

## Vulnerability class
CWE-197 Numeric Truncation Error (secondary: CWE-787 Out-of-bounds Write, CWE-125 Out-of-bounds Read)

## Title
HTSlib 1.24 - 32-bit Index Count Truncation in `bgzf_index_load_hfile()` Leading to Heap Out-of-bounds Write and Read

## CVSS v3.1
`CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:L` → **4.4 MEDIUM**

## Summary (paste into Description)
`bgzf_index_load_hfile()` (bgzf.c:2493) reads an index entry count as `uint64_t` and assigns it to a 32-bit `int` field in `struct bgzidx_t` (`int noffs, moffs;` at bgzf.c:172).

A crafted `.gzi` index declaring `0xFFFFFFFF` entries passes the existing 64-bit `SIZE_MAX` guard. The subsequent `x + 1 = 0x100000000` truncates to 0 when stored into `int`, so `moffs = noffs = 0`. The function then executes `malloc(0)` and immediately writes `offs[0].caddr` / `offs[0].uaddr` (8 bytes) past the 1-byte allocation — a heap out-of-bounds write at bgzf.c:2506.

With `noffs == 0`, `bgzf_useek()` computes `ihi = noffs - 1 == -1`, skips the binary search, and reads `offs[-1].caddr` — a heap out-of-bounds read at bgzf.c:2613.

## Reproduction
1. Build HTSlib 1.24 with `-fsanitize=address`.
2. Create an 8-byte `.gzi` containing little-endian `0xFFFFFFFF`:
   `ff ff ff ff 00 00 00 00`
3. Call `bgzf_open()` → `bgzf_index_load()` → `bgzf_useek()`.
4. ASan reports on the unmodified build:
   `heap-buffer-overflow WRITE of size 8` at `bgzf.c:2506` (allocation at `bgzf.c:2504`)
   and, with the write suppressed in a probe build, `heap-buffer-overflow READ of size 8` at `bgzf.c:2613`.

**Repair A/B:** changing `int noffs, moffs` to `size_t`, casting the assignment, and adding an `INT_MAX` bound makes `bgzf_index_load()` return -1 and `bgzf_useek()` return -1; legitimate indexes still load and seek correctly.

## Root cause
A 64-bit length is stored in a 32-bit signed field without a range check, so a legal-on-paper value truncates to zero. Both the offset write and the binary-search subscript then operate on an empty array.

## References
- https://nvd.nist.gov/vuln/detail/CVE-2026-116742
- https://github.com/advisories/GHSA-r296-8jjg-794r
- https://github.com/samtools/htslib/commit/18dddf02bb2c0053b32acec427723555a24b2873
- https://github.com/samtools/htslib/issues/2113
- https://www.openwall.com/lists/oss-security/2026/10/27/6

## Notes for moderator
- **This is CVE-2026-116742**, publicly disclosed 2026-10-27; fix in 1.25 / 1.24.1. Do not assign a new identifier.
- Submitted only as supplementary reproduction material for an existing entry.

---

# 三、提交前检查清单

| 检查项 | R98 | R99 |
|---|---|---|
| Vendor / Product / Version / Class 齐全 | ✅ | ✅ |
| CVSS v3.1 向量已填 | ✅ 7.5 | ✅ 4.4 |
| PoC 可复现（最小输入已给出） | ✅ 29 字节帧 | ✅ 8 字节 gzi |
| ASan 日志可附 | ✅ | ✅ |
| 是否已有 CVE | 否 | **是（CVE-2026-116742）** |
| 是否请求新 CVE | **勾选** | **不勾选** |
| 所属 CNA | Apache（可能优先） | htslib/GitHub CNA（已分配） |
| 厂商协调 | 待发 security@apache.org | 已完成（原 CVE 流程） |

## 建议顺序
1. **R98 先报 Apache**（`security@apache.org`），再交 VulDB 并附沟通记录——Apache 是 CNA，直接走 VulDB 可能被转交，提前沟通可缩短周期。
2. **R99 不建议单独提交**；若坚持，作为 CVE-2026-116742 的补充材料，明确注明不申请新号。
