# VulDB Submission Form — R106 / Qpid Proton SASL-OUTCOME authentication bypass

**Vendor:** Apache Software Foundation
**Product:** Qpid Proton (C library, `libqpid-proton-core`)
**Affected versions:** 0.41.1; upstream `main` as of 2026-12-14
**Vulnerability class:** Improper Authentication / Improper Input Validation
**Title:** Qpid Proton client authentication-state bypass via malformed AMQP SASL-OUTCOME frame

**CVSS v3.1 vector:** `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N`
**CVSS v3.1 score:** 5.3 (MEDIUM)
**CWE:** CWE-287 (primary), CWE-20 (secondary)

## Summary

A malicious AMQP broker can cause a Qpid Proton C client to set `transport->authenticated = true` without a successful SASL exchange. The generated `pn_amqp_decode_sasl_outcome()` writes the default value `0` into the outcome argument when decoding fails, and always returns the number of bytes consumed rather than a success indicator. `pn_do_outcome()` ignores the result; because `PN_SASL_OK == 0`, a `sasl-outcome` frame with an empty list is treated as authentication success and the client proceeds into the AMQP layer. A username is already present at that point, so a username check does not detect the bypass.

## Reproduction

1. Build Qpid Proton 0.41.1 C library with AddressSanitizer.
2. Create a client transport (default role = client), set user `user`, password `secret`, allowed mechs `PLAIN`, allow insecure mechs.
3. Feed the 32-byte `sasl-mechanisms` frame plus SASL protocol header:
   `414d5150030100000000001802000000005340c00b01e00801a305504c41494e`
4. Observe the client emit `sasl-init` (35 bytes).
5. Feed the 14-byte malformed `sasl-outcome` frame:
   `0000000e02000000005344c00100`
6. Observe `pn_transport_is_authenticated() == 1`, `pn_sasl_outcome() == 0` and the client emitting an AMQP protocol header.

Control frame `0000001102000000005344c00402500140` (code 1 = PN_SASL_AUTH) leaves `authenticated == 0`, `outcome == 1`.

## Root cause

`c/src/sasl/sasl.c:1061` calls `pn_amqp_decode_sasl_outcome()` without a usable success signal. The decoder at `build/c/src/core/frame_consumers.c:671` returns `consumer.position` unconditionally. `consume_ubyte()` at `c/src/core/consumers.h:354` initialises `*outcome = 0` before validating, and `0` is `PN_SASL_OK`. No plugin callback corrects this: `cyrus_sasl_process_outcome()` is empty.

## Impact

A rogue broker can make a client believe SASL authentication succeeded and continue into the AMQP layer with a username populated. Applications authorising operations on `pn_transport_is_authenticated()` or `pn_sasl_outcome()` may act on a forged trust state. No memory corruption or direct data disclosure was observed.

## Fix

Change the generated SASL decoders to report success separately from consumed bytes, and make all `pn_do_*` SASL handlers reject failed decodes. A minimal structural guard in `pn_do_outcome()` was verified: the malformed frame then sets `PN_SASL_PERM` and `authenticated == 0`, while the well-formed control remains unchanged.

## References

- [Apache Qpid Proton 0.41.1 release notes](https://qpid.apache.org/releases/qpid-proton-0.41.1/release-notes.html)
- [CVE-2026-114230 / PROTON-2945](https://qpid.apache.org/cves/CVE-2026-114230.html) — distinct earlier authentication bypass, fixed in 0.41.1
- [Qpid Proton upstream source](https://github.com/apache/qpid-proton)

## Deduplication

CVE-2026-114230 covers AMQP performatives dispatched within the SASL layer and affects versions through 0.40.0; 0.41.1 contains its state guard, which this PoC passes with a genuine `sasl-outcome` frame. No advisory covering decoder-default success for SASL-OUTCOME was found. Upstream `main` still contains the identical code. The earlier R98 finding is a server-side NULL dereference in `pn_do_init()` and is unrelated.
