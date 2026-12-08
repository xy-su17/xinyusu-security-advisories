# Asterisk `chan_ooh323`: Remote Crash via Invalid Q.931 Display IE Length

**Advisory ID:** AST-2026-01  
**Status:** Confirmed locally; ready for private disclosure. No CVE requested/assigned yet.  
**Finder / Reporter:** Xinyu.Su, Information Engineering University, Zhengzhou, China  
**Contact:** xinyu.su@zut.edu.cn  
**Date:** 2026-11-16

## 1. Summary

A remotely reachable defect in Asterisk's optional H.323 add-on (`chan_ooh323`) allows an unauthenticated peer to terminate the Asterisk process with a crafted Q.931 message. The defect is in `ooQ931Decode()` in `addons/ooh323c/src/ooq931.c`.

When an information element (IE) declares a length that extends past the supplied Q.931 buffer, the parser sets `ie->length = -len` instead of dropping the malformed message immediately. It then continues to run IE-specific handlers before returning the error. For a `Display IE` (discriminator `0x28`), the negative length is passed to `memAllocZ()`/`memset()` and `memcpy()`, producing a negative-size operation. If the allocation fails, the error log call contains a `%n` conversion with `ie->length` supplied as the destination pointer, causing an invalid write and an immediate segmentation fault.

The issue remains present in fully patched Asterisk 24.0.0 and in the current upstream `master` branch; it is distinct from CVE-2026-57184 / GHSA-746q-794h-cc7f.

## 2. Affected versions and prerequisites

Confirmed by source inspection on:

- Asterisk 20.20.1
- Asterisk 21.12.3
- Asterisk 22.10.1
- Asterisk 23.4.1
- Asterisk 24.0.0
- Upstream `master`

Prerequisites:

- The `chan_ooh323` add-on channel driver must be explicitly compiled and installed (not enabled by default).
- The H.323 signalling port used by `chan_ooh323` must be reachable by the attacker.
- No authentication is required by the parser itself.

## 3. Root cause

Relevant code in `ooQ931Decode()`:

```c
else if (offset + len > length) {
    alen = 0;
    len = -len;
    rv = Q931_E_INVLENGTH;
}
else alen = len;

ie->length = len;
...
if (ie->discriminator == Q931DisplayIE) {
    if (!(display = memAllocZ(pctxt, ie->length + 1))) {
        OOTRACEERR4("Can't alloc DisplayIE buffer for %n bytes, (%s, %s)\n",
                    ie->length, call->callType, call->callToken);
    } else {
        memcpy(display, ie->data, ie->length);
        ...
    }
}
```

For a malformed Display IE, `ie->length` becomes a negative integer. The handlers still execute before `if (rv != ASN_OK) return rv;`.

Three concrete failure modes were observed:

1. `ie->length + 1 == 0` — allocation succeeds, then `memcpy(..., -1)` performs a negative-size copy.
2. `ie->length + 1 < 0` — `memHeapAllocZ()` performs a negative-size `memset()`.
3. Large failure — `memAllocZ()` returns `NULL`, and the `%n` conversion writes the formatter's character count to the address formed from `ie->length`, e.g. `0x00009fff7fe0`.

The `%n` is almost certainly a typo for `%d`; it is not an attacker-controlled format string, but the destination argument is an integer rather than a pointer.

The earlier fix for CVE-2026-57184 (`00ebdfbc89ed160ae45a2fc0f67f36e36dae48ee`) only added bounds checks around the IE length byte and the User-User IE path. It did not change the negative-length propagation or the Display IE error handler, so the bug survives in every patched release.

## 4. Proof of concept

Minimal raw Q.931 bytes fed to `ooQ931Decode()`:

```text
08 02 00 00 05 28 01
```

Byte meaning:

| Offset | Value | Meaning |
|---|---|---|
| 0 | `0x08` | Protocol discriminator |
| 1 | `0x02` | Call reference length (required by parser) |
| 2-3 | `0x00 0x00` | Call reference |
| 4 | `0x05` | Setup message type |
| 5 | `0x28` | Display IE discriminator |
| 6 | `0x01` | IE length, but no IE data byte follows |

Variants with the final byte set to `0x02`..`0xff` also crash. A valid Display IE (`08 02 00 00 05 28 01 41`) and a packet with no IE (`08 02 00 00 05`) do not crash.

## 5. Verification

A standalone harness compiled the unmodified `ooq931.c`, `memheap.c`, `dlist.c`, and a minimal Asterisk stub layer from Asterisk 24.0.0. The harness calls the real `ooQ931Decode()` with the bytes above.

Results:

| Input | Unmodified 24.0.0 parser | Immediate-return patch |
|---|---|---|
| `baseline_no_ie.bin` | exit 0 | exit 0 |
| `baseline_valid.bin` | exit 0 | exit 0 |
| `trigger_len01.bin` | SIGABRT / ASan `negative-size-param: (size=-1)` in `memcpy` | exit 0 |
| `trigger_len02.bin` | SIGSEGV / ASan `negative-size-param` in `memset` | exit 0 |
| `trigger_lenff.bin` | SIGSEGV at `0x00009fff7fe0` via `%n` in `ooTrace()` | exit 0 |

A length sweep from `0x01` to `0x1f` produced `31/31` crashes before the patch and `0/31` after the patch.

Suggested fix:

```c
else if (offset + len > length) {
    return Q931_E_INVLENGTH;
}
```

Additionally, change `%n` to `%d` in the `DisplayIE` allocation-failure log.

## 6. Impact

A single unauthenticated Q.931 packet can terminate the Asterisk process when the optional H.323 add-on is enabled. Confidentiality and integrity impacts were not observed; the impact is availability.

Suggested CVSS v3.1: `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` (7.5). If the vendor follows its CVSS v4 treatment of the sibling CVE-2026-57184, `AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N` (6.3) may be more comparable.

Weaknesses: CWE-787 (out-of-bounds write), CWE-20 (improper input validation), CWE-134-adjacent `%n` misuse in a constant format string.

## 7. De-duplication

- CVE-2026-57184 / GHSA-746q-794h-cc7f: out-of-bounds read fixed by adding boundary checks around the IE length byte. The `%n`/negative-length path is unchanged and still crashes on 24.0.0 and master.
- CVE-2026-57201 / GHSA-x348-j6c9-77f3: stack overflow in the old `vsprintf()`-based `ooTrace()`. The current code already uses `ast_vasprintf()`; the present crash is an invalid `%n` destination, not a long-message overflow.
- No public advisory, commit, or CVE was found for the invalid-length propagation or the `%n` conversion.

## 8. Recommended disclosure

Report privately through Asterisk's GitHub security advisory flow. Do not open a public issue. Do not publish the PoC until a fix or coordinated release is available. PoC and harness remain local to the authorized research server.
