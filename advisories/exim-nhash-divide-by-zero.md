# Exim: division by zero in `${nhash_0:...}` / `${nh_0:...}` string expansion

**Status:** Private disclosure to the Exim maintainers — submission copy (2026-11-11)
**Vendor:** The Exim Maintainers (exim.org)
**Component:** string expansion, `src/src/expand.c`, `compute_nhash()`
**Affected:** Exim **4.100.1** (tested) and current upstream **master** (source-identical)
**Researcher:** Xinyu.Su — Information Engineering University, Zhengzhou, China
**Classification:** CWE-369 (Divide By Zero) → SIGFPE, process crash (availability)

> **Honest scope statement, please read first.** This is a **deterministic,
> reproducible crash in a stock Exim binary**, with a verified three-line fix
> and no upstream fix on `master`. It is **not** memory corruption, **not** an
> out-of-bounds access, **not** a write primitive and **not** RCE. As with the
> rest of the string-expansion engine, an unauthenticated remote SMTP path is
> **not proven** (see §5). We recommend private disclosure as a robustness /
> security-hardening patch and leave any CVE decision to the maintainers.

---

## 1. Summary

`compute_nhash()` has two modes selected by `value2`:

```c
/* If value2 is unset, just compute one number */
if (value2 < 0)
  s = string_sprintf("%lu", total % value1);
/* Otherwise do a div/mod hash */
else if (value1 == 0 || value2 == 0)
  return NULL;
```

The second branch correctly rejects `value1 == 0`. The **first branch does
not**. The expansion parser initialises `value1 = 0` and `value2 = -1`
("not supplied"), so any `${nhash_0:...}`, `${nh_0:...}` or `${nh_::...}`
expression reaches `total % 0` and raises **SIGFPE**.

In an instrumented build UBSan reports `expand.c:1596:7: runtime error:
division by zero` followed by an ASan `FPE` abort (RC=134). In a
production-like build without sanitizers the process dies with **RC=136
(SIGFPE)**.

---

## 2. Root cause

### 2.1 The unguarded modulo — `src/src/expand.c:1581-1603` (4.100.1)

```c
static uschar *
compute_nhash (uschar *subject, int value1, int value2, int *len)
{
uschar *s = subject;
int i = 0;
unsigned long int total = 0; /* no overflow */

while (*s != 0)
  {
  if (i == 0) i = nelem(prime) - 1;
  total += prime[i--] * (unsigned int)(*s++);
  }

/* If value2 is unset, just compute one number */

if (value2 < 0)
  s = string_sprintf("%lu", total % value1);     /* <-- value1 may be 0 */

/* Otherwise do a div/mod hash */

else if (value1 == 0 || value2 == 0)
  return NULL;
else
  {
  total = total % (value1 * value2);
  s = string_sprintf("%lu/%lu", total/value2, total % value2);
  }

*len = Ustrlen(s);
return s;
}
```

The guard exists **only** in the two-argument branch. This is a validation
asymmetry, not a missing validation everywhere.

### 2.2 Why `value1` can be zero — `expand.c:8486-8529`

```c
/* The others have one or two arguments; for "substr" the first may be
negative. The second being negative means "not supplied". */
else
  {
  pn = &value1;
  if (name[0] == 's' && *arg == '-') { sign = -1; arg++; }
  }

/* Read up to two numbers, separated by underscores */
ret = arg;
while (*arg)
  {
  if (arg != ret && *arg == '_' && pn == &value1)
    { pn = &value2; value2 = 0; if (arg[1]) arg++; }
  else if (!isdigit(*arg) || INT_MAX/10 - 1 < *pn)
    { ... goto EXPAND_FAILED; }
  else
    *pn = (*pn)*10 + *arg++ - '0';
  }
value1 *= sign;

ret = c == EOP_HASH || c == EOP_H
  ? compute_hash(sub, value1, value2, &len)
  : c == EOP_NHASH || c == EOP_NH
  ? compute_nhash(sub, value1, value2, &len)     /* <-- value1 == 0 passes */
  : extract_substr(sub, value1, value2, &len);
```

`value1` starts at 0 and is only rejected for being **non-digit** or **too
large**. Zero is a syntactically legal argument. `value2` stays at its
sentinel `-1` when no second argument is supplied, selecting the unguarded
branch. `compute_hash()` is **not** affected: it normalises `value2 <= 0` to
26 and never performs a division by `value1`.

---

## 3. Reproduction and measured evidence

All experiments used locally built Exim 4.100.1 on Ubuntu 24.04 x86-64,
clang 18.1.3. a local test configuration was used.
Reproducer scripts and raw evidence logs are available on request.

### 3.1 Stock binaries, `-be` mode (no fuzz harness involved)

| Input | `value1` | `value2` | `exim-asan -be` | `exim-plain -be` |
|---|---:|---:|---|---|
| **`${nh_0:abc}`** | 0 | −1 | **RC=134**, UBSan `division by zero` @ `expand.c:1596:7`, then ASan `FPE` | **RC=136 SIGFPE** |
| **`${nhash_0:abc}`** | 0 | −1 | **RC=134**, same | **RC=136 SIGFPE** |
| **`${nh_::abc}`** | 0 | −1 | **RC=134**, same | **RC=136 SIGFPE** |
| `${nh_3:abc}` | 3 | −1 | RC=0 | RC=0 |
| `${nh_3_2:abc}` | 3 | 2 | RC=0 | RC=0 |
| `${nhash_3:abc}` | 3 | −1 | RC=0 | RC=0 |
| `${h_0:abc}` (`compute_hash`) | 0 | −1 | RC=0 | RC=0 |
| `${nhash::abc}` | n/a (parse failure) | | RC=0 | RC=0 |

The FPE was originally found by the in-process `expand_string()` libFuzzer
harness at ~9.4M executions (`crash-184361a144a499a78c2eb8e583f8e039a17b2b60`,
stack `#0 compute_nhash expand.c:1596 → #1 expand_string_internal
expand.c:8529 → #2 expand_string_2`). The fuzz artifact replay through the
stock `-be` binary also produces RC=134, so reproduction **does not depend on
the harness**.

### 3.2 Harness-level confirmation

```
expand.c:1596:7: runtime error: division by zero
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior expand.c:1596:7
==...==ERROR: AddressSanitizer: FPE on unknown address ...
    #0 compute_nhash        expand.c:1596:7
    #1 expand_string_internal expand.c:8529:6
    #2 expand_string_2      expand.c:8819:9
    #3 expand_nc_string     local_scan.h:200:13
    #4 LLVMFuzzerTestOneInput exim_expand_harness_v2.c:91:31
```

---

## 4. Proposed fix (verified)

```diff
--- a/src/src/expand.c
+++ b/src/src/expand.c
@@ -1593,7 +1593,10 @@
 /* If value2 is unset, just compute one number */

 if (value2 < 0)
+  {
+  if (value1 == 0) return NULL;
   s = string_sprintf("%lu", total % value1);
+  }

 /* Otherwise do a div/mod hash */
```

A tighter alternative is to hoist `if (value1 == 0) return NULL;` to the top
of the function so both branches share one guard, and to have the caller set
`expand_string_message` so the expansion fails cleanly (`Failed: ...`) instead
of returning a bare NULL. We verified the minimal form.

### 4.1 Patch verification (deterministic)

`verify_exim_nhash_fpe.sh` recompiles `expand.c` into a binary carrying
the fix and replays the exact same inputs:

| Input | Unpatched harness | **Patched harness** |
|---|---|---|
| `${nh_0:abc}` | RC=134, FPE | **RC=0** |
| `${nhash_0:abc}` | RC=134, FPE | **RC=0** |
| `${nh_::abc}` | RC=134, FPE | **RC=0** |
| `${nh_3:abc}` | RC=0 | RC=0 |
| `${nh_3_2:abc}` | RC=0 | RC=0 |
| `${h_0:abc}` | RC=0 | RC=0 |
| `${nhash_3:abc}` | RC=0 | RC=0 |

No legitimate boundary case regressed. Build logs:
`evidence/exim/e06-build.log`.

---

## 5. Attacker model — what is and is not proven

**Proven**

* An expansion string containing `${nhash_0:...}`, `${nh_0:...}` or
  `${nh_::...}` deterministically crashes the process with SIGFPE.
* The crash occurs in the **stock, non-instrumented** build.
* Upstream `master` is unfixed.
* The three-line fix removes all reproduction cases without regressing
  legal inputs.

**Not proven — must not be overstated**

* **Remote, unauthenticated reachability is unconfirmed.**
  `expand_string_internal()` rejects *tainted* format strings
  (`expand.c:4834`), and SMTP-supplied data is tainted. `${nhash...}`
  references normally live in administrator configuration (ACLs, routers,
  transports), i.e. trusted configuration, not remote input. The same
  double-expansion caveat documented in the companion `$auth<n>` advisory §5 applies here.
* The realistic baseline impact is therefore a **process crash reachable
  through a misconfiguration, a local `-be` invocation, or a trusted
  configuration string**. We did not establish any write primitive, memory
  corruption, information leak or code execution.

**Explicitly excluded**

* Not CWE-125 (OOB read), not CWE-787 (OOB write), not UAF, not RCE.
* Not the same issue as the separate `$auth<n>` OOB read (`find_variable()`,
  `expand.c:1954`): different function, different operator, different CWE.
* Not the same issue as **CVE-2023-42115** (AUTH SPA/NTLM OOB write RCE,
  fixed in 4.96.1).

---

## 6. Deduplication

| Check | Result |
|---|---|
| Upstream `master` `src/src/expand.c` fetched 2026-11-09 (268,513 bytes) | `compute_nhash()` at line 1579 is **byte-identical**: `if (value2 < 0) s = string_sprintf("%lu", total % value1);` with no guard; the `value1 == 0 \|\| value2 == 0` guard remains only in the `else if` branch |
| Local `doc/ChangeLog`, `NEWS` | no entry for `nhash` / `compute_nhash` / division-by-zero |
| Companion advisory / local findings register | distinct root cause, distinct patch |
| Public CVE / advisory search (2026-11-09) | no match for an Exim `${nhash}` / `compute_nhash()` divide-by-zero. The only `expand.c` numeric-error CVE surfaced was **CVE-2014-2972** (Exim before 4.83: mathematical comparisons expanded twice, allowing local privilege escalation / arbitrary commands via a crafted lookup value; CWE-189; fixed in 4.83). Different function, different CWE, different impact, fixed over a decade ago — **not** this issue. Maintainers should still confirm against their private tracker. |

This is **not an already-fixed issue**.

---

## 7. Impact assessment (for maintainer review)

| Field | Suggested value |
|---|---|
| Title | Exim `compute_nhash()` divide-by-zero on zero-valued `${nhash_0:...}` / `${nh_0:...}` argument |
| CWE | **CWE-369** (Divide By Zero) |
| Impact | Deterministic process crash (SIGFPE); denial of service of the affected Exim process. **No memory corruption, no RCE.** |
| CVSS v3.1 **if** a remote unauthenticated path were confirmed | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` → 7.5 HIGH |
| CVSS v3.1 **if** only trusted/local configuration can reach it | `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L` → 3.3 LOW, or no CVE |
| Workaround | Do not use a zero first argument with `${nhash}` / `${nh}`; apply §4 patch |

**We are deliberately not asserting a score or requesting an ID ourselves.**
If the maintainers judge the reachable surface to be configuration-only, a
security-hardening patch without a CVE is entirely reasonable.

---

## 8. Coordinated disclosure

We have not published a PoC or self-assigned a CVE ID. We propose a coordinated
disclosure date (default 90 days) and publication only with the patched release;
please confirm the date. The CVE decision is left to the maintainers.
---

## 9. Scope and limitations of this research

* All work was performed on a single authorised research host against locally
  built open-source Exim binaries, using loopback (127.0.0.1) sessions only.
  No external host or third-party service was scanned, probed or attacked.
* **Not proven:** remote unauthenticated reachability. Reaching the affected
  expansion normally requires a trusted configuration string, a local `-be`
  invocation, or a misconfiguration. We ask the maintainers whether any
  double-expansion path carries remote data.
* **Not claimed:** this is a deterministic SIGFPE / availability issue, not
  memory corruption, an out-of-bounds access, a write primitive or RCE.
* Reproducer scripts are available on request. The stock `-be` results in §3.1
  do not depend on our harness.
