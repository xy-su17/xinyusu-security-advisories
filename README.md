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

The `Host` column records which research workstation produced the finding. Both
hosts operate against the same shared Linux build/target server; `18` is the
remote research box, `Mac` is the local workstation.

| Folder / advisory | Host | Product / component | CWE (primary / secondary) | CVSS v3.1 | Status |
|---|---|---|---|---|---|
| [03_Druid_sql_parser_recursion](03_Druid_sql_parser_recursion/advisory.md) | Mac | Alibaba Druid 1.2.20–1.2.28, `com.alibaba.druid.sql.parser` recursive descent | CWE-674 / CWE-248 | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` (A:L → 5.3 more defensible) | New; `StackOverflowError` escapes `WallProvider.check()`; 1.2.28 unfixed |
| [04_libarchive_set_directory_record](04_libarchive_set_directory_record/advisory.md) | 18 | libarchive ISO9660 writer, `set_directory_record()` | CWE-476 | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | Reported 2026-10-23; independent NULL **read** at `0x18`, no upstream reply for over a month |
| [05_libarchive_set_directory_record_rr](05_libarchive_set_directory_record_rr/advisory.md) | 18 | libarchive ISO9660 writer, `set_directory_record_rr()` (Rock Ridge SL) | CWE-476 | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | Reported 2026-10-23; independent NULL **write** at `0x0`, no upstream reply for over a month |
| [08_rsync_receive_data_flength](08_rsync_receive_data_flength/advisory.md) | Mac | rsync 3.5.2 / master, `receiver.c:receive_data()` | CWE-834 / CWE-770, CWE-400 | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | Reported 2026-11-11; upstream classified non-security, CVE request withdrawn |
| [09_Exim_expand_string_internal](09_Exim_expand_string_internal/advisory.md) | 18 | Exim 4.100.1 / master, `expand_string_internal()` | CWE-459 / CWE-488, CWE-416 (harness only) | 6.8 `AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:H` | Private disclosure; daemon UAF not reproduced |
| [10_Exim_find_variable](10_Exim_find_variable/advisory.md) | 18 | Exim 4.100.1 / master, `find_variable()` | CWE-125 / CWE-681 | 8.2 `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:H` | Private disclosure; remote path not proven |
| [11_Exim_compute_nhash](11_Exim_compute_nhash/advisory.md) | 18 | Exim 4.100.1 / master, `compute_nhash()` | CWE-369 | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | Private disclosure; remote path not proven |
| [12_Squid_StoreEntry_write](12_Squid_StoreEntry_write/advisory.md) | 18 | Squid 7.8 / master, `HttpHdrContRange.cc` + `store.cc` | CWE-190 / CWE-617, CWE-1284 | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | Private disclosure; upstream notified |
| [13_rsync_hash_search](13_rsync_hash_search/advisory.md) | 18 | rsync 3.5.2, `match.c:hash_search()` | CWE-400 / CWE-407 | 7.5 (availability only; maintainers to score) | Patch-bypass of CVE-2026-119741; no ID requested |
| [14_HAProxy_quic_build_ncid](14_HAProxy_quic_build_ncid/advisory.md) | 18 | HAProxy 3.4.7 with `USE_QUIC=1` | CWE-416 | 8.6 `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:H` | Upstream responded; verify CVE status before submitting |
| [15_Asterisk_ooQ931Decode](15_Asterisk_ooQ931Decode/advisory.md) | 18 | Asterisk `chan_ooh323`, `ooQ931Decode()` | CWE-787 / CWE-20 | 7.5 | Verify existing GHSA/CVE coverage before submitting |
| [16_Asterisk_gsm_decode](16_Asterisk_gsm_decode/advisory.md) | 18 | Asterisk GSM translator, `gsm_decode()` | CWE-125 | 4.3 | GHSA issued upstream; verify CVE coverage before submitting |
| [17_FFmpeg_adrc_eof_short_block](17_FFmpeg_adrc_eof_short_block/advisory.md) | Mac | FFmpeg master, `libavfilter/af_adrc.c` EOF short block | CWE-125 | 5.3 `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | Reported 2026-11-17; superseded by entry 20 |
| [18_FFmpeg_apsyclip_eof_short_block](18_FFmpeg_apsyclip_eof_short_block/advisory.md) | Mac | FFmpeg master, `libavfilter/af_apsyclip.c` EOF short block | CWE-125 | 5.3 `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | Reported 2026-11-17; upstream status to verify |
| [19_FFmpeg_speechnorm_nan_hang](19_FFmpeg_speechnorm_nan_hang/advisory.md) | Mac | FFmpeg master, `libavfilter/af_speechnorm.c` NaN handling | CWE-835 | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | Reported 2026-11-17; upstream status to verify |
| [20_FFmpeg_drc_channel](20_FFmpeg_drc_channel/advisory.md) | 18 | FFmpeg master, `libavfilter/af_adrc.c:drc_channel()` | CWE-125 | 5.3 `AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:L` | Ready to submit; privately reported 2026-11-19 |
| [22_Mosquitto_send_connect](22_Mosquitto_send_connect/advisory.md) | 18 | libmosquitto 1.5–1.6.13, 2.0–2.0.22, 2.1.0–2.1.4, `send__connect()` | CWE-908 / CWE-200 | 4.3 `AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N` | Eclipse CNA scope; follow confidential issue first |
| [23_QpidProton_pn_do_init](23_QpidProton_pn_do_init/advisory.md) | 18 | Apache Qpid Proton 0.41.1 / `main`, `pn_do_init()` → `pni_wrap_server_start()` | CWE-476 / CWE-20 | 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | New, unfixed upstream; report to Apache security first |
| [24_HTSlib_bgzf_index_load_hfile](24_HTSlib_bgzf_index_load_hfile/advisory.md) | 18 | HTSlib 1.24, `bgzf_index_load_hfile()` / `bgzf_useek()` | CWE-197 / CWE-787, CWE-125 | 4.4 `AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:L` | CVE-2026-116742; 1.24 unfixed, repro analysis |
| [25_FFmpeg_VVC_sh_slice_address](25_FFmpeg_VVC_sh_slice_address/advisory.md) | 18 | FFmpeg master, `libavcodec/vvc/ps.c:sh_slice_address()` | CWE-125 / CWE-129 | 4.4 `AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:L` | New, unfixed upstream; report to ffmpeg-security |

Numbers follow the original research statistics table. Folders are named
`NN_Project_VulnerableFunction`. Numbers 01–02, 06–07 and 21 are **not** mirrored
here: no advisory, PoC or upstream artifact was produced for them in either
workspace, so there is nothing to publish. Gaps are kept rather than renumbered
so that the folder number always matches the statistics table.

### Mapping to the statistics sheet

The shared WeCom workbook (`日常记录` → sheet `漏挖`) is the authoritative
numbering source. Its row 24 is an unpopulated duplicate of the Qpid entry at
row 23 and was intentionally left in place, so the sheet numbers and the folder
numbers diverge from that point on:

| Sheet 序号 | Library | Folder |
|---|---|---|
| 4 | libarchive.de | `04_libarchive_set_directory_record` |
| 5 | libarchive.de | `05_libarchive_set_directory_record_rr` |
| 23 | Qpid | `23_QpidProton_pn_do_init` |
| 24 | Qpid (empty duplicate row) | — |
| 25 | HTSlib | `24_HTSlib_bgzf_index_load_hfile` |
| 26 | ffmpeg-vvc | `25_FFmpeg_VVC_sh_slice_address` |

All other rows (03–05, 08–20, 22) match their folder prefix exactly. When adding
future entries, take the next free sheet number and note the folder it maps to.


### Scoring notes

CVSS scores follow v3.1. Entries 04–05 score 7.5 with the network vector; if the
product is treated as a local archiver, `AV:L` lowers them to 6.2. For entries 09–11, the network vector is conditional on
maintainer confirmation that a remote double-expansion path exists; the
configuration-only baseline is lower and is stated in each advisory. Entry 13 is
an availability-only CPU-exhaustion issue on a public read-only daemon. Entry 03
scores `A:H` only if one statement can exhaust the request pool; `A:L` (5.3) is
the conservative reading and is argued in the advisory. Entries 14–22 are listed
for archival completeness; check the upstream tracker before requesting a new
identifier, because a CVE or GHSA may already cover them.

### Host notes

- **18** — remote research server. Entries 04–05, 09–16, 20 and 22–25 were
  produced there.
- **Mac** — local workstation. Entries 03, 08 and 17–19 were produced there.

Both hosts share the same Linux build/target server over SSH, so build
instructions and sanitizer output are directly comparable.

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

`03_Druid_sql_parser_recursion/` additionally ships
`evidence/poc_verification.mp4` — an unedited screen recording of the ten
commands in `pocs/make_poc_video.py` being run over SSH, plus
`evidence/poc_session.json` holding the raw stdout of each command so the video
can be audited against the source tree.

## Contact

xinyu.su@zut.edu.cn
