# Security Advisories

Coordinated, evidence-backed vulnerability reports by Xinyu.Su (Information
Engineering University, Zhengzhou, China).

Each numbered folder holds one finding: `advisory.md` (root cause, impact, fix,
deduplication), `pocs/` (minimal reproducers and A/B verification scripts), and
`evidence/` (sanitizer, Valgrind and guard-page logs). Entries are under
coordinated disclosure; PoCs are for maintainer verification and must not be
published before the agreed date.

> **Repository visibility:** private until the maintainers confirm a fix or a
> CVE/GHSA is assigned. See `DISCLOSURE.md`.

## Index

| Folder / advisory | Product / component | CWE (primary / secondary) | CVSS v3.1 | Status |
|---|---|---|---|---|
| [09_Exim_expand_string_internal](09_Exim_expand_string_internal/advisory.md) | Exim 4.100.1 / master, `expand_string_internal()` | CWE-459 / CWE-488, CWE-416 (harness only) | 6.8 `AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:H` | Private disclosure; daemon UAF not reproduced |
| [10_Exim_find_variable](10_Exim_find_variable/advisory.md) | Exim 4.100.1 / master, `find_variable()` | CWE-125 / CWE-681 | 8.2 `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:H` | Private disclosure; remote path not proven |
| [11_Exim_compute_nhash](11_Exim_compute_nhash/advisory.md) | Exim 4.100.1 / master, `compute_nhash()` | CWE-369 | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | Private disclosure; remote path not proven |
| [12_Squid_StoreEntry_write](12_Squid_StoreEntry_write/advisory.md) | Squid 7.8 / master, `HttpHdrContRange.cc` + `store.cc` | CWE-190 / CWE-617, CWE-1284 | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | Private disclosure; upstream notified |
| [13_rsync_hash_search](13_rsync_hash_search/advisory.md) | rsync 3.5.2, `match.c:hash_search()` | CWE-400 / CWE-407 | 7.5 (availability only; maintainers to score) | Patch-bypass of CVE-2026-119741; no ID requested |
| [14_HAProxy_quic_build_ncid](14_HAProxy_quic_build_ncid/advisory.md) | HAProxy 3.4.7 with `USE_QUIC=1` | CWE-416 | 8.6 `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:H` | Upstream responded; verify CVE status before submitting |
| [15_Asterisk_ooQ931Decode](15_Asterisk_ooQ931Decode/advisory.md) | Asterisk `chan_ooh323`, `ooQ931Decode()` | CWE-787 / CWE-20 | 7.5 | Verify existing GHSA/CVE coverage before submitting |
| [16_Asterisk_gsm_decode](16_Asterisk_gsm_decode/advisory.md) | Asterisk GSM translator, `gsm_decode()` | CWE-125 | 4.3 | GHSA issued upstream; verify CVE coverage before submitting |
| [20_FFmpeg_drc_channel](20_FFmpeg_drc_channel/advisory.md) | FFmpeg master, `libavfilter/af_adrc.c:drc_channel()` | CWE-125 | 5.3 `AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:L` | Ready to submit; privately reported 2026-11-19 |
| [22_Mosquitto_send_connect](22_Mosquitto_send_connect/advisory.md) | libmosquitto 1.5–1.6.13, 2.0–2.0.22, 2.1.0–2.1.4, `send__connect()` | CWE-908 / CWE-200 | 4.3 `AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N` | Eclipse CNA scope; follow confidential issue first |
| [23_QpidProton_pn_do_init](23_QpidProton_pn_do_init/advisory.md) | Apache Qpid Proton 0.41.1 / `main`, `pn_do_init()` → `pni_wrap_server_start()` | CWE-476 / CWE-20 | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | New, unfixed upstream; report to Apache security first |
| [24_HTSlib_bgzf_index_load_hfile](24_HTSlib_bgzf_index_load_hfile/advisory.md) | HTSlib 1.24, `bgzf_index_load_hfile()` / `bgzf_useek()` | CWE-197 / CWE-787, CWE-125 | 4.4 `AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:L` | CVE-2026-116742; 1.24 unfixed, repro analysis |
| [25_FFmpeg_VVC_sh_slice_address](25_FFmpeg_VVC_sh_slice_address/advisory.md) | FFmpeg master, `libavcodec/vvc/ps.c:sh_slice_address()` | CWE-125 / CWE-129 | 4.4 `AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:L` | New, unfixed upstream; report to ffmpeg-security |

Numbers follow the original research statistics table (08/17–19/21 are not in
this repository). Folders are named `NN_Project_VulnerableFunction`.

### Scoring notes

CVSS scores follow v3.1. For entries 09–11, the network vector is conditional on
maintainer confirmation that a remote double-expansion path exists; the
configuration-only baseline is lower and is stated in each advisory. Entry 13 is
an availability-only CPU-exhaustion issue on a public read-only daemon. Entries
14–22 are listed for archival completeness; check the upstream tracker before
requesting a new identifier, because a CVE or GHSA may already cover them.

## Layout

```
NN_Project_VulnerableFunction/
├── advisory.md     disclosure copy
├── pocs/           minimal reproducers and A/B verification scripts
└── evidence/       sanitizer, Valgrind and guard-page logs
```

Path placeholders in the scripts: `WORK/` is a writable build directory of
your choosing; `SRC/` is where the corresponding upstream source tree is
checked out. Scripts assume an isolated Linux x86-64 research host.

## Contact

xinyu.su@zut.edu.cn
