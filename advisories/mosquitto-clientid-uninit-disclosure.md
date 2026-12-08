# Uninitialized heap disclosure in CONNECT via Client ID length truncation

**CVE status:** Candidate (not yet assigned). Reported responsibly; no MITRE request by reporter.
**CWE:** CWE-908 (Use of Uninitialized Resource), CWE-200 (Exposure of Sensitive Information)
**Severity:** Moderate (CVSS v3.1 `AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N`, 4.3) — see Impact.
**Component:** libmosquitto (client library), `lib/libmosquitto.c`, `libcommon/utf8_common.c`, `lib/send_connect.c`
**Affected versions:** 1.5–1.6.13, 2.0–2.0.22, 2.1.0–2.1.4 (current `master` `7ae66ca`, 2026-11-19, confirmed affected)
**Patched version:** none released
**Reporter:** Xinyu.Su, Information Engineering University, Zhengzhou, China <xinyu.su@zut.edu.cn>

---

## Summary

`libmosquitto` does not reject a Client ID whose C-string length is exactly 65536 bytes.
`mosquitto_new()` validates the ID with `mosquitto_validate_utf8(id, strlen(id))`, but that
function's upper bound is `len > 65536` (one byte above the maximum representable MQTT
UTF-8 string length of `UINT16_MAX` = 65535). The 65536-byte ID therefore passes validation
and is stored.

When the CONNECT packet is built, `send__connect()` computes the payload length from the
**full** `strlen(clientid)` but writes the Client ID field with the **truncated** 16-bit
cast `(uint16_t)strlen(clientid)`, which wraps 65536 → 0. `packet__alloc()` sizes and
allocates the packet from the full length but deliberately does **not** zero the payload
(`packet_mosq.c`: "Clear memory for everything but the payload"). The result is that
~65535 bytes of uninitialized heap memory are appended after an empty Client ID field and
transmitted to the broker.

This is the same defect class as the already-assigned **CVE-2026-130491**
(GHSA-6hx2-p6j3-qrjg, "Uninitialized heap disclosure in CONNECT through Will payload length
truncation"), whose fix (`952bcb1`) only added a length check to `mosquitto_will_set()`. The
Client ID path was not covered by that fix and is not described by that advisory.

## Details

### Vulnerable code

`libcommon/utf8_common.c:36`:

```c
if(len < 0 || len > 65536){        /* off-by-one: should be 65535 / UINT16_MAX */
    return MOSQ_ERR_INVAL;
}
```

`lib/libmosquitto.c:191` (`mosquitto_reinitialise()`):

```c
if(id){
    if(STREMPTY(id)) return MOSQ_ERR_INVAL;
    if(mosquitto_validate_utf8(id, (int)strlen(id)))  /* 65536 passes */
        return MOSQ_ERR_MALFORMED_UTF8;
    mosq->id = mosquitto_strdup(id);
}
```

`lib/send_connect.c:103-107, 188-190`:

```c
if(clientid){
    payloadlen = (uint32_t)(2U+strlen(clientid));   /* full 65536 */
    ...
}
...
if(clientid){
    packet__write_string(packet, clientid, (uint16_t)strlen(clientid));  /* wraps to 0 */
}
```

`lib/packet_mosq.c:76-90` (`packet__alloc()`) allocates with `mosquitto_malloc()` and only
`memset()`s the struct header and the fixed variable-header bytes; the payload area is left
uninitialized on the explicit assumption that the caller fills it:

```c
(*packet) = mosquitto_malloc(sizeof(struct mosquitto__packet) + packet_length + WS_PACKET_OFFSET);
memset((*packet), 0, sizeof(struct mosquitto__packet));
```

Because the written Client ID length is 0 while `packet_length` accounts for 65538 bytes,
the bytes between the declared end of the payload and the end of the allocated packet are
never written and are sent verbatim.

### Proof of concept

```c
#include <mosquitto.h>
#include <string.h>
#include <stdlib.h>
int main(void){
    char *id = malloc(65537);
    memset(id, 'C', 65536); id[65536] = 0;
    struct mosquitto *m = mosquitto_new(id, true, NULL);   /* succeeds: non-NULL */
    mosquitto_connect(m, "127.0.0.1", 1883, 60);
    mosquitto_loop(m, 1000, 1);                            /* CONNECT sent */
    mosquitto_destroy(m); mosquitto_lib_cleanup(); free(id);
}
```

Built against the unmodified upstream `master` tree (`7ae66ca`), with a local TCP listener
capturing the wire bytes:

- CONNECT fixed header `0x10`, remaining length `65548` (varint `8c 80 04`).
- Variable header: `MQTT`, level 4, flags `0x02` (clean session, no credentials), keepalive `60`.
- Payload: Client ID length field `00 00` (truncated from 65536).
- **65540 bytes follow the Client ID length field in the same `send()` call** and are
  reported by Valgrind as uninitialized heap memory.

Valgrind (unmodified tree), excerpt:

```
==2003043== Syscall param socketcall.sendto(msg) points to uninitialised byte(s)
==2003043==    at 0x4EC70FD: send (send.c:28)
==2003043==    by 0x48675E6: packet__write (packet_mosq.c:304)
==2003043==    by 0x48686DE: send__connect (send_connect.c:217)
==2003043==  Address 0x4fdf64c is 60 bytes inside a block of size 65,600 alloc'd
==2003043==    at 0x486724F: packet__alloc (packet_mosq.c:76)
==2003043==  Uninitialised value was created by a heap allocation
==2003043== ERROR SUMMARY: 1 errors from 1 contexts
```

### A/B verification

| Build | `mosquitto_new(65536-byte id)` | Wire bytes captured | Valgrind errors |
|---|---|---|---|
| Upstream `7ae66ca` (unmodified) | non-NULL | 65554 | 1 (uninitialized in `send()`) |
| Upstream + `utf8_common.c` bound `65536 → 65535` | `NULL` | 0 (no CONNECT) | 0 |

The one-line fix also rejects the value at `mosquitto_new()`, so the attacker-controlled
oversized ID never reaches the serializer.

### Why this is distinct from CVE-2026-130491

- CVE-2026-130491's advisory names only `mosquitto_will_set()` / `mosquitto_will_set_v5()`
  and the Will payload; its fixing commit `952bcb1` changed only `lib/will_mosq.c` and
  `lib/send_connect.c:116` (`will->msg.payloadlen > UINT16_MAX`).
- open issue `#3582` (2026-05-02) reports the analogous truncation for the **password**
  field and is still open with no maintainer response or fix.
- Neither the advisory, the fix, nor any open issue covers the **Client ID** field or the
  `mosquitto_validate_utf8()` off-by-one. A repository-wide issue search for clientid
  truncation / 65536 / uninitialized returned zero results.
- Affected code is in three files (`libmosquitto.c`, `utf8_common.c`, `send_connect.c`) and
  the root cause (the off-by-one in the shared UTF-8 validator) is distinct from the
  missing Will payload check.

## Impact

An application that passes a 65536-byte Client ID to `mosquitto_new()` — e.g. an ID built
from attacker-influenced device identity, token, or configuration data — transmits
uninitialized heap memory from the client process to any broker it connects to. The
disclosed bytes are adjacent to the CONNECT packet buffer and may contain pointers or
other remnants of prior heap allocations. The broker receives them as trailing bytes after
the parsed CONNECT payload.

Attack precondition: the application must accept an attacker-controlled 65536-byte string
as the Client ID. This is a client-side information disclosure, not a remote broker
compromise. CVSS v3.1 base 4.3 (`AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N`) reflects the need
for the application to relay attacker data and the limited, heap-adjacent disclosure.
This matches the severity of CVE-2026-130491 (Moderate, CWE-200 + CWE-908).

## Recommended fix

Change `libcommon/utf8_common.c:36` from:

```c
if(len < 0 || len > 65536){
```

to:

```c
if(len < 0 || len > 65535){
```

and, defensively, add `if(strlen(clientid) > UINT16_MAX) return MOSQ_ERR_INVAL;` at the
top of `send__connect()` (mirroring the Will payload check in `952bcb1`), so any future
caller that bypasses `mosquitto_new()` validation cannot reach the truncation.

## Evidence inventory

- `/opt/work/artifacts/R63/r63-clientid/poc_clientid_trunc.c` — minimal PoC
- `/opt/work/artifacts/R63/r63-clientid/captured.bin` — 65554-byte CONNECT capture, SHA256 `a057acfe57506665f081fc6817186e0a578ef55347e993a1f0186a6c04cb1333`
- `/opt/work/artifacts/R63/r63-clientid/valgrind_clientid.log` — vulnerable build, 1 error
- `/opt/work/artifacts/R63/r63-clientid/valgrind_clientid_patched2.log` — patched build, 0 errors
- `/opt/work/artifacts/R63/r63-clientid/poc_password_trunc.c`, `valgrind.log`, `valgrind_patched.log` — corroborating evidence for the parallel password path (excluded: covered by issue #3582)
