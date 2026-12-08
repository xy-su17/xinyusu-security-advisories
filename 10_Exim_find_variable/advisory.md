# Exim: out-of-bounds global read in `$auth<n>` variable expansion

**Status:** Private disclosure to the Exim maintainers — submission copy (2026-11-11)
**Vendor:** The Exim Maintainers (exim.org)
**Component:** string expansion, `src/src/expand.c`, `find_variable()`
**Affected:** Exim **4.100.1** (tested) and current upstream **`master`** (source-identical)
**Researcher:** Xinyu.Su — Information Engineering University, Zhengzhou, China
**Classification:** CWE-125 (Out-of-bounds Read), secondary CWE-681 / CWE-20

> **Honest scope statement, please read first.** This is a **genuine
> out-of-bounds read confirmed in a stock Exim binary**, with a verified
> one-line fix and no upstream fix on `master`. It can cause a process crash
> (SIGSEGV) and reads an attacker-influenceable negative index from a global
> array. It is **not** a heap overflow, **not** a write primitive, and **not
> RCE**. Whether an unauthenticated remote SMTP peer can reach it is **not
> proven** — see §5. We recommend private disclosure and leave the CVE
> decision to the maintainers after they assess the attack surface.

---

## 1. Summary

`find_variable()` parses `$auth<n>` / `$regex<n>` variables using:

```c
int n = Ustrtoul(name + 4, &endptr, 10);      /* strtoul -> unsigned long */
if (!*endptr && n != 0 && n <= AUTH_VARS)
    return auth_vars[n-1] ? auth_vars[n-1] : US"";
```

`Ustrtoul()` is `strtoul()`, which returns `unsigned long`. The result is
implicitly narrowed to `int n`. The condition checks the **upper** bound
(`n <= AUTH_VARS`, = 4) and rejects only the single value `n == 0`; it does
**not** check `n > 0`. Consequently:

* Values that overflow `strtoul` return `ULONG_MAX`, which narrows to `n = -1`;
* More importantly, values that do **not** overflow but exceed `INT_MAX` —
  e.g. `$auth4294967295` (2³²−1) — narrow to a **controllable negative
  integer** without any error or diagnostic.

For any such `n`, `n != 0` and `n <= AUTH_VARS` both hold, so the code reads
`auth_vars[n-1]` **before** the 4-element global array, then dereferences
whatever pointer value it finds there as a NUL-terminated string and returns
it as the expansion result.

The same pattern exists for `$regex<n>` under `WITH_CONTENT_SCAN`.

---

## 2. Root cause

`src/src/expand.c:1947-1962` (4.100.1):

```c
/* Handle $auth<n>, $regex<n> variables. */

if (Ustrncmp(name, "auth", 4) == 0)
  {
  uschar *endptr;
  int n = Ustrtoul(name + 4, &endptr, 10);
  if (!*endptr && n != 0 && n <= AUTH_VARS)
    return auth_vars[n-1] ? auth_vars[n-1] : US"";
  }
#ifdef WITH_CONTENT_SCAN
else if (Ustrncmp(name, "regex", 5) == 0)
  {
  uschar *endptr;
  int n = Ustrtoul(name + 5, &endptr, 10);
  if (!*endptr && n != 0 && n <= REGEX_VARS)
    return regex_vars[n-1] ? regex_vars[n-1] : US"";
  }
#endif
```

Contributing facts:

| Item | Value |
|---|---|
| `AUTH_VARS` | 4 (`build-Linux-x86_64/config.h:49`) |
| `auth_vars` | `const uschar *auth_vars[AUTH_VARS];` (`globals.c:526`), 32 bytes |
| `Ustrtoul` | `strtoul(CCS(s),CSS(t),b)` (`mytypes.h:139`) |
| `name` | produced by `read_name()` from the expansion string; digits are accepted |
| Taint gate | `expand_string_internal()` rejects **tainted** format strings (`expand.c:4834`) |

Because the returned pointer is used as a C string, the consequences are:
(1) a null/invalid pointer → SIGSEGV; (2) a pointer to readable memory →
that memory is emitted as the expansion result, i.e. a potential information
disclosure channel; (3) a NULL pointer value → empty string, silently.

---

## 3. Reproduction and measured evidence

All experiments used locally built Exim 4.100.1 on Ubuntu 24.04 x86-64,
clang 18.1.3, ASan+UBSan. Both the **stock `exim` binary in `-be` mode**
(`exim.c:1758 expansion_test_line`) and a purpose-built libFuzzer harness
were used. a local test configuration was used.

Reproducer scripts and raw evidence logs are available on request.

### 3.1 Stock binary, ASan-instrumented (`exim-asan -be`)

| Input | Result |
|---|---|
| `$auth4` | `RC=0`, valid upper bound, empty value |
| `$auth0` | `RC=0`, `Failed: unknown variable name "auth0"` (correctly rejected) |
| `$auth5` | `RC=0`, `Failed: unknown variable name "auth5"` (correctly rejected) |
| **`$auth18446744073709551616`** | **`RC=134`, ASan `global-buffer-overflow` at `expand.c:1954`** |
| **`$auth99999999999999999999999999`** | **`RC=134`, same ASan report** |
| **`${if eq{${auth99999999999999999999}}{x}{y}{n}}`** | **`RC=134`, same ASan report (nested form)** |

Representative ASan report from the stock binary:

```text
ERROR: AddressSanitizer: global-buffer-overflow on address 0x5a40c9619870
READ of size 8 at 0x5a40c9619870 thread T0
    #0 find_variable          expand.c:1954
    #1 expand_string_internal expand.c:4981
    #2 expand_string_2        expand.c:8819
    #3 expand_nc_string       local_scan.h:200
    #4 expansion_test_line    exim.c:1779
    #5 main                   exim.c:5552

0x5a40c9619870 is located 16 bytes before global variable 'auth_vars'
  defined in globals.c:526 (0x5a40c9619880) of size 32
```

The harness independently found the same defect at 3,215 and ~900k executions
while fuzzing `expand_string()` (5.6M executions total, 8,840 coverage edges).

### 3.2 Controllable negative index (no overflow needed)

Using values below `ULONG_MAX` but above `INT_MAX`, the truncated `int` is an
attacker-chosen negative number, selecting a chosen offset before `auth_vars`:

| Input | `(int)n` | Index read | Stock ASan binary |
|---|---:|---|---|
| `$auth4294967295` | −1 | `auth_vars[-2]` | `global-buffer-overflow` |
| `$auth4294967294` | −2 | `auth_vars[-3]` | `global-buffer-overflow` |
| `$auth4294967292` | −4 | `auth_vars[-5]` | `global-buffer-overflow` |
| `$auth4294967291` | −5 | `auth_vars[-6]` | `global-buffer-overflow` |
| `$auth4294967288` | −8 | `auth_vars[-9]` | `global-buffer-overflow` |

This makes the out-of-bounds offset **selectable**, not merely incidental.

### 3.3 Behaviour of the non-instrumented binary (`exim-plain -be`)

| Input | Result |
|---|---|
| `$auth4` / `$auth0` / `$auth5` | `RC=0`; `0`/`5` correctly rejected |
| `$auth4294967295`, `$auth18446744073709551616` | `RC=0`, **silent** OOB read (null pointer value → empty string) |
| **`$auth2147483648`** | **`RC=139` SIGSEGV**, with `SIGSEGV (fault address: ...) SEGV_MAPERR` in the Exim log |
| `${if eq{${auth4294967295}}{x}{y}{n}}` | `RC=0`, returns `n` (OOB read returns empty) |

So in a production build the defect ranges from a **silent out-of-bounds
read** to a **process crash**, depending on the pointer value found at the
chosen offset.

### 3.4 Patch verification (deterministic)

| Binary | `$auth18446744073709551616` | `$auth999...` | nested form | `$auth4` |
|---|---|---|---|---|
| Unpatched | `RC=134` OOB | `RC=134` OOB | `RC=134` OOB | `RC=0` |
| **Patched (`n > 0`)** | **`RC=0`** | **`RC=0`** | **`RC=0`** | **`RC=0`** |

Verified with `verify_exim_auth_oob.sh`, which also confirms the stock
`-be` binary reproduces before the fix.

---

## 4. Proposed fix (verified)

```diff
--- a/src/src/expand.c
+++ b/src/src/expand.c
@@ -1950,7 +1950,7 @@
   {
   uschar *endptr;
   int n = Ustrtoul(name + 4, &endptr, 10);
-  if (!*endptr && n != 0 && n <= AUTH_VARS)
+  if (!*endptr && n > 0 && n <= AUTH_VARS)
     return auth_vars[n-1] ? auth_vars[n-1] : US"";
   }
 #ifdef WITH_CONTENT_SCAN
@@ -1958,7 +1958,7 @@
   {
   uschar *endptr;
   int n = Ustrtoul(name + 5, &endptr, 10);
-  if (!*endptr && n != 0 && n <= REGEX_VARS)
+  if (!*endptr && n > 0 && n <= REGEX_VARS)
     return regex_vars[n-1] ? regex_vars[n-1] : US"";
   }
 #endif
```

Stronger hardening we would also suggest (not required to fix this issue):

* keep the parsed value in `unsigned long` and compare against `AUTH_VARS`
  **before** narrowing, avoiding all conversion surprises;
* check `errno == ERANGE` after `Ustrtoul()`;
* consider a shared helper for the `$auth<n>` / `$regex<n>` / `$<n>` numeric
  variable parsing, since all three use narrowing conversions.

---

## 5. Attacker model — what is and is not proven

**Proven**

* A string expansion containing `$auth<large-number>` triggers an OOB read.
* The offset is attacker-selectable via the numeric value.
* The stock binary crashes for at least one value; others silently read OOB.
* Upstream `master` is unfixed.
* The one-line fix removes all reproduction cases.

**Not proven — must not be overstated**

* **Remote, unauthenticated reachability is unconfirmed.** `expand_string()`
  rejects *tainted* format strings (`expand.c:4834`), and SMTP-supplied data is
  tainted. In normal operation `$auth<n>` references appear in administrator
  configuration (ACLs, routers, transports, authenticators), i.e. the string
  is trusted configuration, not remote input.
* Exim documents some **double-expansion** paths (`expand.c:8826` — inline ACL
  in `acl_smtp_*`, `tls_sni` for a DANE verify callout). We did **not**
  establish that any of them lets a remote peer place an attacker-chosen
  `$auth<number>` token into a re-expanded string. Confirming or ruling this
  out requires maintainer knowledge of the configuration surface.
* Therefore the realistic baseline impact is a **crash / OOB read reachable
  through a misconfiguration, a local `-be` invocation, or a trusted config
  string**. We did **not** observe a write primitive, code execution, or a
  reliable information leak (the OOB reads yielded either NULL or an invalid
  pointer in our builds).

**Explicitly excluded**

* Not CWE-787 (out-of-bounds write), not a heap overflow, not use-after-free.
* Not RCE.
* Not the same issue as **CVE-2023-42115** ("Exim AUTH Out-Of-Bounds Write
  RCE"), which is a buffer overflow in the SPA/NTLM AUTH command parser
  (`auths/` code), fixed in 4.96.1. This issue is in the *string expansion engine*,
  is a **read**, and is present in 4.100.1 / master.

---

## 6. Deduplication

| Check | Result |
|---|---|
| Upstream `master` `src/src/expand.c:1944-1952`  | **byte-identical** to 4.100.1; `n != 0 && n <= AUTH_VARS` still present |
| Local `doc/ChangeLog`, `NEWS` | no entry for `$auth<n>` / `auth_vars` index validation |
| Web search for existing CVE/advisory | only CVE-2023-42115 (different path, fixed 4.96.1); no match for expansion-engine `$auth<n>` OOB read |

This is **not an already-fixed issue**.

---

## 7. Impact assessment (for maintainer review)

| Field | Suggested value |
|---|---|
| Title | Exim `find_variable()` out-of-bounds read on `$auth<n>` / `$regex<n>` index |
| CWE | **CWE-125** (Out-of-bounds Read); secondary CWE-681 (Incorrect Conversion between Numeric Types) |
| Impact | Out-of-bounds global read; process crash (SIGSEGV); potential information disclosure. **No write, no RCE.** |
| CVSS v3.1 **if** a remote unauthenticated path is confirmed | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:H` → **8.2 HIGH** |
| CVSS v3.1 **if** only trusted/local configuration can reach it | `AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:H` → **5.5 MEDIUM** (or lower / no CVE) |
| Attack vector | Network SMTP **or** local configuration, depending on §5 assessment |
| Known workaround | Do not reference out-of-range `$auth<n>` / `$regex<n>` in configuration; apply §4 patch |

**We are deliberately not asserting a score or requesting an ID ourselves.**
The maintainers should confirm the reachable attack surface first; if they
judge it configuration-only, a security patch without a CVE is entirely
reasonable.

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
  invocation, or a misconfiguration. No reliable information leak was observed
  (the out-of-bounds reads yielded NULL or an invalid pointer in our builds).
  We ask the maintainers whether any double-expansion path carries remote data.
* **Not claimed:** this is not an out-of-bounds write, a write primitive or RCE.
* Reproducer scripts are available on request. The stock `-be` results in §3.1
  do not depend on our harness.
