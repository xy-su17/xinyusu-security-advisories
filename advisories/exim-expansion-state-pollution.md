# Exim: failed string expansion leaves numeric expansion state behind across message boundaries

**Status:** Private disclosure to the Exim maintainers — submission copy (2026-11-11)
**Vendor:** The Exim Maintainers (exim.org)
**Component:** string expansion engine, `src/src/expand.c`, `expand_string_internal()`
**Affected:** Exim **4.100.1** (tested) and current upstream **master** (source-identical in the relevant code)
**Researcher:** Xinyu.Su — Information Engineering University, Zhengzhou, China
**Classification:** CWE-459 (Incomplete Cleanup) / CWE-664 / CWE-488 (data exposed to wrong session); downstream consequence CWE-416 (Use After Free) observed in harness only

> **Scope — please read first.** In a stock Exim binary a failed
> expansion leaves `$1`/`$2`/`$0` set for later expansions because the failure
> exit does not restore caller state. This failure can be triggered by
> **unauthenticated remote message data** (a malformed RFC 2047 charset in a
> `Subject:` header) with a syntactically correct, administrator-supplied ACL
> expression, and the leaked value survives `RSET` / a message boundary in a
> real daemon: a later message's ACL decisions can depend on data from an
> earlier one (CWE-459 / CWE-488).
>
> **What is not proven:** the heap use-after-free was **not** reproduced in a
> stock daemon — 0 ASan UAF reports and 0 Valgrind/memcheck Invalid reads;
> 33/33 UAF free stacks originate in our two-phase harness's own
> `store_reset()`. The failing expression must appear in configuration. This
> is **not** an out-of-bounds write, a write primitive or RCE. We recommend
> private disclosure and leave the CVE decision to the maintainers.

---

## 1. Summary

`expand_string_internal()` saves the global numeric expansion variables
(`expand_nstring[]`, `expand_nlength[]`, `expand_nmax`) and `lookup_value` in
seven places before running a nested operator, and restores them on the
**success** path. Both failure labels — `EXPAND_FAILED_CURLY` and
`EXPAND_FAILED` — simply `expand_level--; return NULL;` with **no restore at
all**.

Consequently, any expansion that fails after a nested operator has populated
`$1`, `$2`, `$item` or `$value` leaves those globals pointing into dynamic
store. Exim resets that store at message boundaries (`store_reset()` in
`smtp_in.c:1946`, `receive.c:2213/2321`), while `message_start()`
(`store.c:1339`) only manages the pool mark and never touches
`expand_nmax`/`expand_nstring[]`/`auth_vars[]`. A later expansion that reads a
numeric variable can therefore dereference freed memory.

---

## 2. Root cause

### 2.1 Failure exit does not restore — `expand.c:8770-8795` (4.100.1)

```c
EXPAND_FAILED_CURLY:
if (malformed_header)
  expand_string_message = US"missing or misplaced { or } ...";
else if (!expand_string_message || !*expand_string_message)
  expand_string_message = US"missing or misplaced { or }";

/* At one point, Exim reset the store to yield (if yield was not NULL), but
that is a bad idea, because expand_string_message is in dynamic store. */

EXPAND_FAILED:
if (left) *left = s;
DEBUG(expand) { ... }
if (resetok_p && !resetok) *resetok_p = FALSE;
expand_level--;
return NULL;
```

### 2.2 Save/restore is success-only — `expand.c:5160-5200`

```c
int save_expand_nmax =
  save_expand_strings(save_expand_nstring, save_expand_nlength);
uschar * save_lookup_value = lookup_value;

Uskip_whitespace(&s);
if (!(next_s = eval_condition(s, &resetok, ...)))
  goto EXPAND_FAILED;              /* <-- skips the restore below */

switch (process_yesno(...))
  {
  case 1: goto EXPAND_FAILED;      /* <-- also skips */
  case 2: goto EXPAND_FAILED_CURLY;
  }

lookup_value = save_lookup_value;
restore_expand_strings(save_expand_nmax,
                       save_expand_nstring, save_expand_nlength);
break;
```

The same pattern occurs at the other six save sites (`5253/5410`,
`6247/6345`, `6358/6593`, `6605/6701`, `6730/6802`). Upstream `master`
contains **7 `save_expand_strings()` calls and 7 `restore_expand_strings()`
calls**, i.e. every restore is paired with a success path; none is on a
failure path.

### 2.3 Store lifetime at message boundaries

| Location | Behaviour |
|---|---|
| `smtp_in.c:1946` | `message_tidyup(); store_reset(reset_point); message_start(); return store_mark();` on HELO / RSET / message reset |
| `store.c:1339` `message_start()` | only sets `message_reset_point = store_mark()` in `POOL_MESSAGE`; **no reference to `expand_nmax`, `expand_nstring[]` or `auth_vars[]` anywhere in `store.c`** |
| `smtp_in.c:3662/3670` | the only places resetting `expand_nmax` / `auth_vars[]`, and they run **only for an AUTH command** |
| `globals.c:803` | `int expand_nmax = -1;` — process-lifetime global |

---

## 3. Reproduction and measured evidence

All experiments used locally built Exim 4.100.1 on Ubuntu 24.04 x86-64,
clang 18.1.3, ASan+UBSan. Reproducer scripts and raw evidence logs are available on request.

### 3.1 Stock binary — deterministic state leak (no harness involved)

`exim-asan -C <config> -be` processes one expansion per line **in a single
process**:

| Input sequence | Result on the following lines |
|---|---|
| `${if match{abcdef}{(a)(b)}{Y}{N}}` (well-formed control) | `Y`; then `$1`, `$2`, `$item`, `$value`, `$0` are **all empty** |
| **`${if match{abcdef}{(a)(b)}{Y}{N}`** (missing `}`) | `Failed: ... did not close with '}'`; then **`$1` → `a`, `$2` → `b`, `$0` → `ab`** |
| `${extract{1}{:}{a:b}` (missing `}`) | failure, then a later probe yields `a` |

The malformed forms take `goto EXPAND_FAILED` before
`restore_expand_strings()`, so the regex capture groups remain in the global
numeric variables. **This is reproducible in the unmodified `-be` code path.**

### 3.2 Two-phase harness — deterministic heap-use-after-free

`exim_uaf_harness.c` splits each input at the first newline:

```
phase 1  expand_string(A)          // may leave stale state
         store_reset(mark)         // HELO / RSET / message boundary
phase 2  expand_string(B)          // may dereference the stale pointer
```

It is built against a tree carrying the verified companion `memmove`, `n > 0` and `value1 == 0` fixes, so known signals cannot mask it.

```text
ERROR: AddressSanitizer: heap-use-after-free on address 0x529001914228
READ of size 1 in __asan_memmove
    #1 string_catn              string.c:1302
    #2 expand_string_internal   expand.c:5031
    #3 expand_string_2          expand.c:8822
    #5 LLVMFuzzerTestOneInput   exim_uaf_harness.c:116   (phase 2)
freed by thread T0 here:
    free <- internal_store_reset store.c:932 <- store_reset_3 store.c:968
         <- LLVMFuzzerTestOneInput           exim_uaf_harness.c:115
previously allocated by thread T0 here:
    malloc <- internal_store_malloc <- pool_get <- store_get_3
           <- string_get_trc       <- expand_string_internal expand.c:4847
           <- read_subs            expand.c:2293
           <- expand_string_internal expand.c:6254
           <- eval_condition       expand.c:3108
           <- expand_string_internal expand.c:5169
           <- LLVMFuzzerTestOneInput           exim_uaf_harness.c:114 (phase 1)
```

### 3.2.1 Corroboration: nine independent UAF reports, one root cause

After enabling `ASAN_OPTIONS log_path` on the long-running single-phase
fuzzer, a total of **9** `heap-use-after-free` reports were captured (the
first of these was the `READ of size 1409` report mentioned below). All nine
share exactly the same allocation, free and read sites:

```text
READ  : strlen <- expand_string_internal  expand.c:5004:17
FREED : free <- internal_store_reset      store.c:932  <- store_reset_3 store.c:968
ALLOC : malloc <- internal_store_malloc  store.c:1207 <- pool_get       store.c:470
```

Read sizes vary (3, 4, 94, 176, 225, 570, 933, 1054 and 1409 bytes) because
the stale `$n` value is whatever the failed nested operator left behind, but
the intermediate frames show the dangling pointer being consumed from seven
different expansion contexts: `eval_condition:3105`, `read_subs:2290`, and
`expand_string_internal` at `5166`, `6413`, `6832`, `6947` and `7513`, plus
the plain `expand_string_2` entry point. In other words this is one root
cause with broad reach inside the expansion engine, not a one-off harness
accident. Two different harness designs (single-phase long-running and the
dedicated two-phase A/B model) converge on it.

The first captured report in detail:

```text
READ of size 1409 in strlen <- expand_string_internal:5004
  <- eval_condition:3105 <- expand_string_internal:5166
freed by the harness's per-iteration store_reset()
allocated by gstring_grow <- string_cat <- expand_string_internal:6322/6852
```

A full re-classification of all **286** saved crash artifacts in the same
round found **no additional distinct root cause**: 155 `${run}` harness
artefacts (`expand.c:5920`), 56 `${acl}` SEGV (`log.c:1025`), 42
`negative-size-param` (`acl.c:4403`), 19 clean, 6 `strlen@4843` (known
harness artefact), 3 at `expand.c:5885` (same `${run}` family), 4 OOB-read cases (`expand.c:1954`), 1 divide-by-zero (`expand.c:1596`).

**Reproduction note (stated plainly):** the two saved crash artifacts do not
reproduce when replayed individually, and repeating one input 1–12 times in
one process also does not. The UAF requires a **specific sequence of different
expansions**, which is why a dedicated two-phase harness was needed. We are
not claiming a single-line remote trigger.

### 3.3 Patch verification — controlled A/B

| Run | Fuzz time | Executions | UAF reports | Crash artifacts | Exit |
|---|---:|---:|---:|---:|---:|
| Unpatched two-phase fuzzer | 180 s budget, aborted early | **31,426** | **2** | 2 | RC=134 |
| **Patched two-phase fuzzer** | **181 s (full)** | **303,083** | **0** | **0** | **RC=0** |

The patched binary ran **9.6× more executions over the full duration** with
zero ASan reports, while four representative legitimate seeds still returned
RC=0 (no regression). Logs:
`evidence/exim/e07-patched-fuzz.log`.

### 3.4 Data-triggered failure and cross-message pollution in a real daemon

An earlier reproduction required a **malformed** expansion string (a missing
`}`), i.e. a mistake in administrator configuration. We therefore looked for
a failure driven by **data** rather than by configuration syntax, and found
one in the RFC 2047 decoder.

`config.h.defaults:86` sets `HEADERS_CHARSET` to `"ISO-8859-1"`, so
`headers_charset` is non-NULL **by default**. The `${rfc2047d:...}` item
(`expand.c:8132`) calls `rfc2047_decode()`; when the encoded word names an
unsupported charset, `iconv_open()` fails, `rfc2047_decode2()` sets `*error`,
and `expand.c:8137` executes `goto EXPAND_FAILED`. No syntax error is
involved.

#### 3.4.1 Stock binary, `-be`, syntactically perfect expressions

`verify_exim_e07_data_trigger.sh` feeds six line sequences to
`exim-asan -C <default config> -be`.
`BAD = =?ZZZINVALID?Q?abc?=`, `GOOD = =?UTF-8?Q?abc?=`:

| Case | Line 1 | `$1` | `$2` | `$0` |
|---|---|---|---|---|
| `ctl_ok_if` | `${if match{abcdef}{(a)(b)}{Y}{N}}` | empty | empty | empty |
| `ctl_ok_rfc` | `...{${rfc2047d:GOOD}}...` | empty | empty | empty |
| `fail_plain_rfc` | `${rfc2047d:BAD}` | empty | empty | empty |
| **`fail_nested_rfc`** | `${if match{abcdef}{(a)(b)}{${rfc2047d:BAD}}{N}}` | **`a`** | **`b`** | **`ab`** |
| `fail_nested_sg` | `${sg{abcdef}{(a)(b)}{${rfc2047d:BAD}}}` | empty | empty | empty |
| `fail_map` | `${map{a:b}{${rfc2047d:BAD}}}` | empty | empty | empty |

All cases RC=0. The failing line prints
`Failed: iconv_open("ISO-8859-1", "ZZZINVALID") failed: Invalid argument`.
The nested `${if match}` case leaks exactly as the malformed-brace case did.

#### 3.4.2 Real `exim` daemon, unauthenticated SMTP session

`verify_exim_e07_daemon.sh` adds three *valid* lines to a stock default
configuration:

```exim
acl_smtp_mail = acl_check_mail
acl_check_mail:  warn logwrite = WB_PROBE_DOLLAR1=[$1]; accept
acl_check_data:  warn set acl_m_trigger =
                 ${if match{abcdef}{(a)(b)}{${rfc2047d:$h_subject:}}{N}}
```

A local socket session sends message 1 with the header
`Subject: =?ZZZINVALID?Q?abc?=`. The daemon logs the failure and defers it:

```text
temporarily rejected after DATA: failed to expand ACL string
"${if match{abcdef}{(a)(b)}{${rfc2047d:$h_subject:}}{N}}":
iconv_open("ISO-8859-1", "ZZZINVALID") failed: Invalid argument
```

After `RSET`, the next `MAIL FROM` runs `acl_check_mail`, which expands
`$1`. Observed `mainlog` lines (two independent sessions, control first):

```text
CONTROL, well-formed =?UTF-8?Q?abc?= :
  WB_PROBE_DOLLAR1=[localhost]     (message 1)
  WB_PROBE_DOLLAR1=[localhost]     (after RSET, message 2)
HOSTILE, =?ZZZINVALID?Q?abc?= :
  WB_PROBE_DOLLAR1=[localhost]     (message 1)
  WB_PROBE_DOLLAR1=[a]             (after RSET, message 2)  <-- stale $1
```

This is a **cross-message, attacker-controlled change to a global expansion
variable in a stock daemon**, established with a control. A later message's
ACL decisions can therefore consume data left by an earlier, different
message.

#### 3.4.3 Negative result that must be kept

The same daemon runs produced **0** `heap-use-after-free` reports. The only
sanitizer output was the already-known `host.c:98` signed-shift UBSan noise
(E-02) and an `smtp_in.c:489` function-pointer-type UBSan notice. The
two-phase harness UAF is therefore **not reproduced in a stock daemon**; the
likely reason is that the harness resets a store mark covering the pool in
which `read_subs()` allocated `$1`, while the daemon's message boundary
resets a different pool/mark. We do **not** claim the UAF is remotely
reachable.

---

### 3.5 Three independent attempts to close the UAF gap — all negative

A follow-up investigation set out specifically to answer the one open question from §3.4.3:
why a real daemon shows the state leak but **no** UAF. Three complementary
lines of work were completed.

#### 3.5.1 Root-cause confirmation: the message boundary does not clear the globals

`smtp_reset()` (`smtp_in.c:1854-1947`) was read line by line. It explicitly
clears `lookup_value`, `acl_var_m`, sender/recipient state, rate limiters,
malware/spam variables and the warning-message list, then calls
`message_tidyup()` and `store_reset(reset_point)`. It contains **no**
assignment to `expand_nmax`, `expand_nstring[]`, `expand_nlength[]` or
`auth_vars[]`. The only places in the tree that reset `expand_nmax` are the
AUTH command handlers in `smtp_in.c`. This confirms at source level that a
failed expansion's numeric variables survive every SMTP message boundary —
the state leak is structural, not an artefact of our config.

A wider static sweep of `expand_string_internal()` found **80+ distinct
`goto EXPAND_FAILED` / `EXPAND_FAILED_CURLY` exits** but only **four**
`save_expand_strings()`/`restore_expand_strings()` pairs (at `expand.c:5161`,
`5252`, `6247`, `6358`), all on success paths. Two of them are bypassed by
failure exits that occur *before* their restore:

* `EITEM_SG` (`${sg}`): save at 6247, regex match overwrites
  `expand_nmax`/`expand_nstring[]` at 6308-6314, but the nested replacement
  expansion `if (!(insert = expand_string(sub[2]))) goto EXPAND_FAILED;` at
  6324 precedes the restore at 6345.
* `EITEM_EXTRACT`: save at 6358, several `goto EXPAND_FAILED` exits in its
  argument-reading branches precede its restore.

This widens the *code* defect from one operator to a function-wide pattern,
and is why the §4 patch snapshots state at **function entry** and restores
at the shared failure label rather than patching individual operators.

#### 3.5.2 Those extra operators are NOT new trigger surfaces (negative result)

`verify_exim_e07_second_surface.sh` tested five operator families with
**syntactically perfect** expressions whose only difference was the RFC 2047
charset name controlled by remote message data, against a stock
`exim-asan -be` process:

```text
hit_if_match   LEAK           $1=a  $2=b  $0=ab
hit_sg         NO LEAK        probes all empty
hit_extract    NO LEAK        probes all empty
hit_reduce     NO LEAK        probes all empty
hit_map        NO LEAK        probes all empty
```

All five controls were clean. The reason is that the remote-data failure
occurs inside `read_subs()` / argument expansion **before** `${sg}`,
`${extract}`, `${reduce}` and `${map}` overwrite `expand_nstring[]`, so there
is nothing to restore. **We therefore do not claim these as additional
reachable trigger surfaces.** The demonstrated trigger remains the
`${if match}` / `eval_condition` path. (An earlier draft of this script
mis-classified the literal `"> "` prefix printed by `-be` as a leaked value
and reported five false LEAKs; the parser was corrected and the run repeated.)

#### 3.5.3 Valgrind/memcheck on a real daemon — no logical UAF observed

ASan cannot see an arena-based logical UAF: `internal_store_reset()`
(`store.c:860-940`) only rewinds `pp->next_yield` and does **not** free the
current block. However `store.c:889` issues
`VALGRIND_MAKE_MEM_NOACCESS(ptr, newlength)` over the whole rewound region,
which memcheck *can* observe. Three facts made this test viable:

* `exim-plain` was built with `memcheck.h` enabled (`NVALGRIND` undefined);
  12 `rol` client-request instructions were found in `internal_store_reset()`.
* `store.c:496` re-issues `VALGRIND_MAKE_MEM_UNDEFINED` on each `store_get()`,
  so a stale pointer only produces a report if it sits in a block that was
  genuinely `free()`d, or is read before re-allocation.
* The stock test config enables TLS; OpenSSL's `tls_openssl_init()` generates
  >10,000,000 uninitialised-value reports. The first Valgrind run hit
  Valgrind's error limit and printed *"I'm not reporting any more"*, which
  would have **silently truncated** the very report we were looking for. The
  rerun used `--undef-value-errors=no --error-limit=no`. This does not weaken
  the target signal: `Invalid read of size N` from a NOACCESS region or a
  freed block is an **addressability** error and is still fully reported.

`verify_exim_e07_valgrind_uaf.sh` drives a real `exim-plain` daemon under
memcheck with a 16 kB folded hostile `Subject:` (chosen to force `read_subs()`
to allocate `$1` across store blocks), a well-formed control, and a `RSET`
boundary. Two further experimental defects were found and fixed before the
final run: the config sets `hosts_proxy = 127.0.0.1`, so the PROXY header must
be the **first bytes on the connection** (`verify_exim_proxy_order.sh`:
`PROXY_FIRST` → `250 EHLO`, `GREET_FIRST` → `503 Command refused`); and a
session-validity guard was added so an unreachable-ACL run can never be
mistaken for a clean result.

Final validated run (`SESSION_VALIDATED: ACLs were reached`):

```text
CONTROL  EHLO 250 / DATA 250 OK
HOSTILE  EHLO 250 / DATA 451 (iconv_open("ISO-8859-1","ZZZINVALID") failed)
WB_R8_DOLLAR1=[localhost]           <- control / first MAIL FROM
WB_R8_DOLLAR1=[=?ZZZINVALID?Q?abc?= AAAA...]  <- 16 kB stale $1 after RSET
Valgrind logs: 7,  ERROR SUMMARY: 0 errors from 0 contexts (x6)
Invalid read/write: 0   state-leak-shaped blocks: 0
```

**Interpretation.** The long, attacker-controlled `$1` survives the message
boundary in the real daemon (so the cross-message pollution is confirmed
again, in a third independent toolchain), but neither ASan nor Valgrind
observes any out-of-lifetime memory access. The stale value points into store
that the daemon keeps addressable at that boundary. **The harness UAF is
therefore a harness-lifecycle result and must not be reported as a remotely
exploitable use-after-free.** Combined with §3.4.2, the finding's demonstrated
impact is cross-message state pollution (CWE-459 / CWE-488), nothing more.

#### 3.5.4 Full re-classification of 531 crash artifacts and 33 UAF reports

`classify_exim_crashes_r8.sh` replayed every artifact of the completed
main fuzz cycle with the same patched binary used in the earlier run, and performed
stack-level de-duplication of all ASan `heap-use-after-free` reports:

| Cluster | Count | Disposition |
|---|---|---|
| `heap-buffer-overflow` @ `expand.c:5920` | 301 | `${run}` harness artefact |
| `SEGV` @ `log.c:1025` | 92 | `${acl}` cluster, harness artefact |
| `negative-size-param` @ `acl.c:4403` | 75 | `${acl}` cluster, harness artefact |
| CLEAN | 45 | — |
| `heap-buffer-overflow` `strlen` @ `expand.c:4843` | 6 | known harness artefact |
| `global-buffer-overflow` + `SEGV` @ `expand.c:1954` | 4 + 1 | `$auth<n>` OOB read |
| `heap-buffer-overflow` @ `expand.c:5885` | 3 | `${run}` sibling site |
| `FPE` @ `expand.c:1596` | 1 | divide-by-zero |
| OTHER | 2 | — |

**No new root-cause cluster** appeared; the distribution is the earlier
distribution scaled up. Of the 33 UAF reports, **all 33 share one identical
free stack**:

```text
internal_store_reset@store.c:932 > store_reset_3@store.c:968
  > LLVMFuzzerTestOneInput@exim_expand_harness_v2.c:98
```

i.e. the reset is performed **by the harness itself**, not by a daemon
message boundary. READ sites are only two shapes (`expand.c:5004` `strlen`
and `string.c:1302` `string_catn`, reading `$n`), over 25 distinct mid-stack
contexts; READ sizes range 1–697563 bytes. ALLOC stacks are only two shapes
(`string_get_tainted_trc@functions.h:1005` ×25 and
`store_newblock_3@store.c:1166` ×8). This is a single root cause with many
call paths — exactly the §4 patch's target — and independently corroborates
that the UAF is harness-bound.

---

## 4. Proposed fix (verified)

Snapshot caller state at function entry and restore it at the failure exit.
`EXPAND_FAILED_CURLY` falls through into `EXPAND_FAILED`, so one insertion
covers both labels and all seven save sites.

```diff
--- a/src/src/expand.c
+++ b/src/src/expand.c
@@ -4830,6 +4830,19 @@
 int save_expand_nlength[EXPAND_MAXN+1];
 BOOL resetok = TRUE, first = TRUE, textonly = TRUE;

+/* Snapshot the caller's numeric-variable state on entry. A failed
+ * expansion must not leave $1/$item/$value pointing into store that a
+ * later store_reset() frees. */
+int entry_nmax = expand_nmax;
+const uschar * entry_nstring[EXPAND_MAXN+1];
+int entry_nlength[EXPAND_MAXN+1];
+for (int i = 0; i <= entry_nmax && i <= EXPAND_MAXN; i++)
+  {
+  entry_nstring[i] = expand_nstring[i];
+  entry_nlength[i] = expand_nlength[i];
+  }
+uschar * entry_lookup_value = lookup_value;
+
 expand_level++;
@@ -8781,6 +8794,14 @@
 EXPAND_FAILED:
+/* Undo state left behind by failed nested operators. */
+lookup_value = entry_lookup_value;
+expand_nmax = entry_nmax;
+for (int i = 0; i <= entry_nmax && i <= EXPAND_MAXN; i++)
+  {
+  expand_nstring[i] = entry_nstring[i];
+  expand_nlength[i] = entry_nlength[i];
+  }
 if (left) *left = s;
```

**Maintainer review requested on semantics.** A few callers may currently
(rely on) reading `$1` after a failed expansion — e.g. `smtp_in.c` expands
`au->set_id` even after authentication failure. The snapshot/restore changes
that behaviour to the pre-call state. An alternative is to add an explicit
`restore_expand_strings()` before each failure `goto` at the seven save sites,
which is more surgical but touches more lines. We verified the centralized
form; we did not benchmark either option.

---

## 5. Attacker model — what is and is not proven

**Proven**

* A failed expansion leaks `$1`/`$2`/`$0` into later expansions in a stock
  binary (`-be`).
* The failure exit does not restore caller state; this is true on `master`.
* `message_start()` does not clear the numeric-variable globals; only an AUTH
  command resets them.
* With an explicit `store_reset()` between the failed expansion and the next
  one, ASan reports a heap UAF in our harness, and the verified fix removes
  it.
* **Daemon evidence:** the failed expansion can be caused by **unauthenticated
  message data alone** (a malformed RFC 2047 charset in a `Subject:` header)
  with a syntactically correct ACL expression and the default configuration.
* **Daemon evidence:** in a real `exim` daemon the leaked `$1` is still `a` on the
  next `MAIL FROM` after `RSET`, while a well-formed-header control keeps
  the normal value. Cross-message state pollution is therefore demonstrated,
  not merely modelled.
* **Follow-up evidence:** `smtp_reset()` was confirmed to clear `lookup_value`,
  `acl_var_m` and all other per-message state but **not** `expand_nmax`,
  `expand_nstring[]`/`expand_nlength[]` or `auth_vars[]`. Only AUTH command
  handlers reset those. The leak is structural (§3.5.1).
* **Follow-up evidence:** a 16 kB attacker-controlled `$1` was shown to survive a
  `RSET` boundary in a real daemon running under Valgrind/memcheck, with the
  session validated by an explicit ACL-reachability guard (§3.5.3).
* **Follow-up evidence:** all **531** crash artifacts of the completed fuzz cycle were
  re-classified (no new root-cause cluster), and all **33** UAF reports were
  de-duplicated at stack level — 33/33 free stacks are the harness's own
  `store_reset()` (§3.5.4).

**Not proven — must not be overstated**

* **A stock Exim daemon was NOT driven into the UAF.** The daemon run *did* drive a
  stock daemon into the state leak over SMTP (§3.4.2), but those same runs
  produced **0** ASan UAF reports. A follow-up run additionally ran the daemon under
  Valgrind/memcheck with the NOACCESS annotations active and a long,
  cross-block `$1`: **0 errors, 0 Invalid reads** (§3.5.3). The UAF remains
  a harness-only result.
  The configuration used `acl_check_mail` / `acl_check_data` lines that an
  administrator must add; we did not find a way to trigger the whole chain
  from an entirely default configuration with no custom expansion at all.
* **What remains configuration-dependent.** The failing expression itself
  still has to appear in administrator configuration: our daemon used a
  custom `acl_check_data` line containing `${rfc2047d:$h_subject:}`. That
  expression is syntactically valid and is a documented way to decode
  headers, but it is **not** part of the stock default config. The *data*
  that makes it fail is fully remote and unauthenticated.
  `expand_string_internal()` still rejects tainted *format* strings
  (`expand.c:4834`), so this is not a way to inject arbitrary expansion
  syntax from the wire. Whether any shipped ACL, router or transport
  contains an equivalent expression is a maintainer question.

  The path itself is now demonstrated rather than hypothetical:
  `expand.c:8132` (`${rfc2047d:}`) and `expand.c:1734` (`$h_*`) both run
  remote header data through `rfc2047_decode2()`, and the wire-driven parser
  entry points are `smtp_in.c:2048/2111/5664` (MAIL FROM, RCPT TO, SMTP
  command data) and `receive.c:2873/3223/4368` (header addresses).
* In the harness we observed a **read** of freed memory (1–697563 bytes
  across 33 reports). No write to freed memory, no out-of-bounds write, no
  write primitive and no code execution were observed. In the daemon **no**
  freed memory access was observed at all, under either ASan or Valgrind.
* **Negative result:** the statically suspicious save/restore pairs
  in `${sg}`, `${extract}`, `${reduce}` and `${map}` are **not** additional
  remotely triggerable leak surfaces in our tests (§3.5.2). We explicitly
  do not claim them.

**Explicitly excluded**

* Not RCE, not a heap overflow, not an out-of-bounds write.
* Not the same root cause as the `$auth<n>` OOB read (`find_variable()` index validation), the `compute_nhash()` divide-by-zero or the `string_catn()` overlap UB;
  this is global-state lifetime management in the failure exit.

---

## 6. Deduplication

| Check | Result |
|---|---|
| Upstream `master` `src/src/expand.c` | `EXPAND_FAILED_CURLY` at 8693 and `EXPAND_FAILED` at 8704 are **byte-identical** to 4.100.1: no restore before `return NULL` |
| `master` function entry | byte-identical, no entry snapshot |
| `master` save/restore count | 7 `save_expand_strings()` / 7 `restore_expand_strings()`, all restores on success paths |
| Local `doc/ChangeLog`, `NEWS` | no entry for expansion failure state restoration / numeric-variable leak |

This is **not an already-fixed issue**. Maintainers should still confirm
against their private tracker.

---

## 7. Impact assessment (for maintainer review)

| Field | Suggested value |
|---|---|
| Title | Exim `expand_string_internal()` failure path leaves numeric expansion state behind across message boundaries |
| CWE | **CWE-459** (Incomplete Cleanup) / **CWE-664**; **CWE-488** (Exposure of Data Element to Wrong Session) for the demonstrated cross-message leak; downstream **CWE-416** (Use After Free) in the harness only |
| Impact | Deterministic cross-expansion state leak, **demonstrated in a real daemon** across a `RSET`/message boundary using attacker-controlled header data (including a 16 kB value): a later message's ACL decisions can consume stale `$n` left by an earlier one. In a harness modelling the boundary, additionally a heap UAF / process crash. **No write primitive, no RCE; daemon UAF not reproduced under either ASan or Valgrind/memcheck.** |
| CVSS v3.1 **if** a remote path is confirmed | `AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:H` → 6.8 MEDIUM (configuration-dependent; maintainers to score) |
| CVSS v3.1 **if** configuration/local only | `AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:L` → low, or no CVE |
| Workaround | Avoid malformed expansion expressions in configuration; apply §4 patch |

**We are deliberately not asserting a score or requesting an ID ourselves.**
If maintainers judge the reachable surface to be configuration-only, a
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
* **Not proven: a use-after-free in a stock daemon.** A purpose-built two-phase
  harness produces a deterministic ASan heap-use-after-free when an explicit
  `store_reset()` occurs between a failed expansion and the next one, but the
  daemon produced **0** ASan UAF reports and **0** Valgrind/memcheck Invalid
  reads. All **33** UAF reports de-duplicated from the fuzz corpus have their
  free stack in the harness's own `store_reset()`, never at a daemon message
  boundary. The UAF must not be described as remotely exploitable.
* **Still configuration-dependent:** the failing expression must appear in
  administrator configuration; only the *data* that drives it to failure is
  remote and unauthenticated. `expand_string_internal()` rejects tainted
  format strings, so this is not arbitrary expansion-syntax injection.
* **Not claimed:** no out-of-bounds write, no write primitive, no RCE. The
  `${sg}` / `${extract}` / `${reduce}` / `${map}` save/restore pairs are
  not additional trigger surfaces in our tests.
* Reproducer scripts and harnesses are available on request.
