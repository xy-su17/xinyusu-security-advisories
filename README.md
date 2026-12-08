# Security Advisories

Coordinated, evidence-backed vulnerability reports by Xinyu.Su (Information
Engineering University, Zhengzhou, China).

This repository holds the sanitized disclosure copies of independent findings.
Each entry includes a root-cause analysis, a minimal reproducer where available,
and before/after fix evidence. Entries are **under coordinated disclosure**;
PoCs are provided for maintainer verification and must not be published before
the agreed disclosure date.

> **Repository visibility:** private until the maintainers confirm a fix or a
> CVE/GHSA is assigned. See `DISCLOSURE.md`.

## Index

| # | Advisory | Product / component | CWE (primary / secondary) | CVSS v3.1 | Status |
|---|---|---|---|---|---|
| 1 | [FFmpeg `adrc` heap-buffer-overflow read](advisories/ffmpeg-af-adrc-heap-oob-read.md) | FFmpeg master, `libavfilter/af_adrc.c` | CWE-125 | 5.3 `AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:L` | Ready to submit; privately reported 2026-11-19 |
| 2 | [Exim `$auth<n>` global out-of-bounds read](advisories/exim-auth-n-oob-read.md) | Exim 4.100.1 / master, `expand.c:find_variable()` | CWE-125 / CWE-681 | 8.2 `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:H` | Private disclosure; remote path not proven |
| 3 | [Exim `${nhash_0:}` divide-by-zero](advisories/exim-nhash-divide-by-zero.md) | Exim 4.100.1 / master, `expand.c:compute_nhash()` | CWE-369 | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | Private disclosure; remote path not proven |
| 4 | [Exim expansion state pollution across messages](advisories/exim-expansion-state-pollution.md) | Exim 4.100.1 / master, `expand.c:expand_string_internal()` | CWE-459 / CWE-488, CWE-416 (harness only) | 6.8 `AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:H` | Private disclosure; daemon UAF not reproduced |
| 5 | [Squid Content-Range integer overflow](advisories/squid-content-range-integer-overflow.md) | Squid 7.8 / master, `HttpHdrContRange.cc` + `store.cc` | CWE-190 / CWE-617, CWE-1284 | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | Private disclosure; upstream notified |
| 6 | [rsync `blength=1` mitigation bypass](advisories/rsync-blength1-mitigation-bypass.md) | rsync 3.5.2, `match.c:hash_search()` | CWE-400 / CWE-407 | 7.5 (availability only; maintainers to score) | Patch-bypass of CVE-2026-119741; no ID requested |
| 7 | [HAProxy QUIC retired-CID use-after-free](advisories/haproxy-quic-retired-cid-uaf.md) | HAProxy 3.4.7 with `USE_QUIC=1` | CWE-416 | 8.6 `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:H` | Upstream responded; verify CVE status before submitting |
| 8 | [Asterisk `chan_ooh323` invalid-length write](advisories/asterisk-ooh323-invalid-length.md) | Asterisk `chan_ooh323`, `ooQ931Decode()` | CWE-787 / CWE-20 | 7.5 | Verify existing GHSA/CVE coverage before submitting |
| 9 | [Asterisk GSM translator out-of-bounds read](advisories/asterisk-gsm-oob-read.md) | Asterisk GSM translator, `codec_gsm` | CWE-125 | 4.3 | GHSA issued upstream; verify CVE coverage before submitting |
| 10 | [Mosquitto Client ID uninitialized heap disclosure](advisories/mosquitto-clientid-uninit-disclosure.md) | libmosquitto 1.5–1.6.13, 2.0–2.0.22, 2.1.0–2.1.4 | CWE-908 / CWE-200 | 4.3 `AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N` | Eclipse CNA scope; follow confidential issue first |

### Scoring notes

CVSS scores follow v3.1. For entries 2–4, the network vector is conditional on
maintainer confirmation that a remote double-expansion path exists; the
configuration-only baseline is lower and is stated in each advisory. Entry 6 is
an availability-only CPU-exhaustion issue on a public read-only daemon. Entries
7–10 are listed for archival completeness; check the upstream tracker before
requesting a new identifier, because a CVE or GHSA may already cover them.

## Layout

```
advisories/   disclosure copies (root cause, impact, fix, deduplication)
pocs/         minimal reproducers and A/B verification scripts
evidence/     sanitizer, Valgrind and guard-page logs
```

Path placeholders in the scripts: `WORK/` is a writable build directory of
your choosing; `SRC/` is where the corresponding upstream source tree is
checked out. Scripts assume an isolated Linux x86-64 research host.

## Contact

xinyu.su@zut.edu.cn
