# Asterisk GSM translator reads past RTP payload on non-frame-aligned lengths

**Status:** private draft for responsible disclosure. Do not publish the PoC.

## Summary

Asterisk's GSM-to-linear translator guesses the decoder frame size from the
length of an inbound audio frame. When the frame length is not a multiple of
the MSGSM frame length (65 bytes), it selects the 33-byte GSM frame size and
loops with `x < f->datalen`. This is a ceiling-style loop while the codec's
sample accounting is floor-style (`160 * datalen / 33`). A crafted RTP payload
with a trailing partial GSM frame therefore causes `gsm_decode()` to read a
full 33-byte frame from a pointer where fewer than 33 bytes remain.

The issue is the same floor/ceil mismatch class as CVE-2026-57192
(GHSA-qf8j-jp7h-c5hx) in `codec_codec2.c`, but the GSM sibling path remains
unfixed in Asterisk 24.0.0 and in current master as of 2026-11-17.

## Affected versions

At least:

* Asterisk 24.0.0
* Asterisk master as of 2026-11-17

Older supported branches likely contain the same loop, but the full affected
range should be confirmed by the upstream maintainers.

No patched version was available at the time of this draft.

## Preconditions

* `codec_gsm` is loaded.
* The attacked endpoint has the GSM codec negotiated.
* The attacker can send RTP to that endpoint, normally as an authenticated SIP
  endpoint or via an IP-matched endpoint.

## Root cause

`codecs/codec_gsm.c:gsmtolin_framein()`:

```c
int flen = (f->datalen % MSGSM_FRAME_LEN == 0) ?
    MSGSM_FRAME_LEN : GSM_FRAME_LEN;

for (x=0; x < f->datalen; x += flen) {
    ...
    src = f->data.ptr + x;
    ...
    gsm_decode(tmp->gsm, src, dst + pvt->samples);
}
```

With a 34-byte GSM payload:

* `gsm_samples()` computes `160 * (34 / 33) = 160` samples, i.e. one full GSM
  frame of budget.
* The frame is accepted by `res_rtp_asterisk.c` with `datalen = 34` and passed
  through `ast_translate()` without alignment validation.
* `gsmtolin_framein()` sets `flen = 33` and decodes at offsets 0 and 33.
* The second decode consumes bytes 33..65, although only byte 33 is present.

A minimal RTP payload is one valid 33-byte GSM frame followed by one arbitrary
byte.

## Proof of concept

A private helper is available at `archive/R38-asterisk-gsm-frame-length/R38-poc.py`.
It emits a single RTP packet with payload type 3 (GSM) and a 34-byte payload:

```text
datalen = 34
gsm_samples() budget = 160 (one GSM frame)
selected flen = 33
decode offsets = [0, 33]
second decode at x=33 requires bytes [33,66), only [33,34) present
=> 32 bytes read beyond the declared RTP payload
```

The helper does not send anything unless `--host` is supplied.

## Verification

A guard-page harness copied verbatim from `gsmtolin_framein()` was run against
the vulnerable loop and a complete-frame-only version. The input was placed
at the end of a readable page followed by `PROT_NONE`, and filled cyclically
with a valid GSM frame.

```text
LEN      PRE_RC   POST_RC
1        139      0
16       139      0
32       139      0
33       0        0
34       139      0
64       139      0
65       0        0
66       0        0
98       139      0
99       0        0
100      139      0
128      139      0
129      139      0
130      0        0
131      139      0
```

`PRE_RC=139` is SIGSEGV at the guard page. `POST_RC=0` uses the fix
`x + flen <= f->datalen`.

Backtrace for `len=34`:

```text
Program received signal SIGSEGV, Segmentation fault.
0x00007ffff7fafb53 in gsm_decode () from /lib/x86_64-linux-gnu/libgsm.so.1
#0  0x00007ffff7fafb53 in gsm_decode () from /lib/x86_64-linux-gnu/libgsm.so.1
#1  0x00005555555578bd in gsmtolin_framein (...) at gsm_guard_pre.c:59
#2  0x0000555555557b9f in main (...) at gsm_guard_pre.c:107
```

### Additional: exact-size heap allocation (valgrind)

To model an RTP path where the payload is copied into a right-sized buffer, the
same verbatim loop was run with the frame placed in a `malloc(datalen)` block.
AddressSanitizer does not report it because `gsm_decode()` lives in the
uninstrumented shared library `libgsm.so`. Valgrind/memcheck does, and the
number of out-of-bounds bytes matches the partial-frame shortfall exactly:

```text
len   Invalid reads (valgrind)
33    0        (complete frame)
34    32       (33-byte frame, only 1 byte present)
35    31
64    2
65    0        (MSGSM complete frame)
66    0        (2x GSM complete frame)
67    32
98    1
99    0        (3x GSM)
100   32
130   0        (2x MSGSM)
131   1
```

Stack (len=34):

```text
Invalid read of size 1
  at gsm_decode (libgsm.so.1.0.19)
  by gsmtolin_framein
  Address is 0 bytes after a block of size 34 alloc'd
```

This shows that whenever a crafted payload is copied into a right-sized buffer,
the read is a deterministic heap out-of-bounds access, not only a page-edge
artifact.

### Information-disclosure evaluation (negative)

With a fixed 34-byte payload and varied controllable bytes immediately after
the allocation, the second `gsm_decode()` consistently rejected the partial
frame (`rc=-1`, no second decoded frame). The out-of-bytes do reach the
decoder, but arbitrary adjacent heap bytes do not form a valid GSM frame, so
this is not a reliable information-disclosure path. Impact should be described
as availability/correctness, with SIGSEGV only under specific allocation
layouts.

## Impact

An endpoint allowed to use GSM can make Asterisk read one to 32 bytes past the
declared RTP payload. In the normal RTP receive path the frame sits inside the
8192-byte `rtp->rawdata` buffer, so a deterministic crash was not observed
there. Two stronger layouts were demonstrated: (1) a guard-page placement,
where the read becomes a SIGSEGV; and (2) a right-sized heap allocation, where
valgrind confirms a deterministic heap out-of-bounds read of exactly the
partial-frame shortfall. The most common consequence is that the trailing
partial frame fails GSM decoding and is dropped; a crash requires the payload
to end at an allocation or page boundary.

This is an out-of-bounds read, not a demonstrated RCE. Controlled experiments
show adjacent heap bytes reaching the decoder do not reliably form a valid GSM
frame, so reliable information disclosure is not claimed. Final impact
assessment is deferred to upstream.

## Recommended fix

Only decode complete frames, matching the floor-style sample accounting:

```c
for (x = 0; x + flen <= f->datalen; x += flen) {
    ...
}
```

Alternatively, reject non-frame-aligned GSM payloads before translation.

## De-duplication

* Distinct from CVE-2026-57192 / GHSA-qf8j-jp7h-c5hx, which fixed the same
  class in `codec_codec2.c`.
* Distinct from R37's Q.931 Display IE issue and from the Q.931 party-number
  and UNISTIM advisories.
* No public Asterisk advisory for `codec_gsm.c` frame-length handling was
  found during this research.

## Suggested severity

Moderate. Suggested CVSS v3.1 vector:

```text
CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L
```

Upstream should assign the final severity.
