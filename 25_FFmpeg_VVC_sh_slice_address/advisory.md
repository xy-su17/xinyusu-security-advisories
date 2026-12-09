#  — FFmpeg VVC decoder: out-of-bounds read of `row_bd[]` in `sh_slice_address()` for non-rectangular slices

**Date:** 2026-12-09
**Target:** FFmpeg `libavcodec/vvc/ps.c`, upstream `FFmpeg/FFmpeg` master
**Reporter:** Xinyu.Su — Information Engineering University, Zhengzhou, China (xinyu.su@zut.edu.cn)
**Status:** New. Upstream master is unfixed (verified 2026-12-09). No matching CVE found.

---

## 1. Summary

FFmpeg's VVC (H.266) decoder reads `pps->row_bd[tile_y]` without validating that
`tile_y` refers to an existing tile. When a stream uses **non-rectangular
slices** (`pps_rect_slice_flag == 0`) and carries a `slice_address` at or beyond
the tile count, `tile_y = slice_address / num_tile_columns` exceeds
`num_tile_rows`, and the read runs past the end of a heap array sized
`num_tile_rows + 1` elements.

The rectangular-slice branch of the same function has an explicit bound check
(`pic_level_slice_idx > pps_num_slices_in_pic_minus1`); the non-rectangular
branch has none. Twelve independent crash artifacts from a decoder fuzz campaign
all land on this single read.

---

## 2. Affected component

| Item | Value |
|---|---|
| Product | FFmpeg |
| Component | `libavcodec/vvc/ps.c` |
| Function | `sh_slice_address()` |
| Fault line | `ps.c:1383` (also `1391` in the tile loop) |
| Version | current master; the code is byte-identical to upstream as of 2026-12-09 |
| Build | clang 18, `--toolchain=clang-asan`, `tools/target_dec_vvc_fuzzer` |

---

## 3. Root cause

### 3.1 Array size — `ps.c:353-360`

```c
    pps->col_bd        = av_calloc(r->num_tile_columns  + 1, sizeof(*pps->col_bd));
    pps->row_bd        = av_calloc(r->num_tile_rows  + 1,    sizeof(*pps->row_bd));
    ...
    for (int i = 0, j = 0; i < r->num_tile_rows; i++) {
        pps->row_bd[i] = j;
        j += r->row_height_val[i];
```

`row_bd` has exactly `num_tile_rows + 1` entries, so the only valid subscripts
are `0 .. num_tile_rows`.

### 3.2 The unchecked subscript — `ps.c:1369-1394`

```c
static int sh_slice_address(VVCSH *sh, const H266RawSPS *sps, const VVCPPS *pps)
{
    const int slice_address     = sh->r->sh_slice_address;

    if (pps->r->pps_rect_slice_flag) {
        int pic_level_slice_idx = slice_address;
        for (int j = 0; j < sh->r->curr_subpic_idx; j++)
            pic_level_slice_idx += pps->r->num_slices_in_subpic[j];
        if (pic_level_slice_idx > pps->r->pps_num_slices_in_pic_minus1)   /* guarded */
            return AVERROR_INVALIDDATA;
        ...
    } else {
        int tile_x = slice_address % pps->r->num_tile_columns;
        int tile_y = slice_address / pps->r->num_tile_columns;            /* unguarded */
        const int slice_start_ctb = pps->row_bd[tile_y] * pps->ctb_width
                                  + pps->col_bd[tile_x] * pps->r->row_height_val[tile_y];
        ...
        for (int tile_idx = slice_address;
             tile_idx <= slice_address + sh->r->sh_num_tiles_in_slice_minus1;
             tile_idx++) {
            tile_x = tile_idx % pps->r->num_tile_columns;
            tile_y = tile_idx / pps->r->num_tile_columns;                 /* unguarded */
            sh->num_ctus_in_curr_slice += pps->r->row_height_val[tile_y]
                                        * pps->r->col_width_val[tile_x];
        }
    }
```

`slice_address` is read directly from the slice header, i.e. it is
attacker-controlled. Nothing constrains it to `num_tile_columns *
num_tile_rows - 1` before it is divided by `num_tile_columns`. The result
`tile_y` indexes `row_bd[]` and `row_height_val[]`, both sized by
`num_tile_rows`.

The asymmetry is the defect: the rectangular path validates its computed index,
the non-rectangular path does not.

### 3.3 Observed fault

```text
==ERROR: AddressSanitizer: heap-buffer-overflow
READ of size 2
    #0 sh_slice_address   libavcodec/vvc/ps.c:1383
    #1 sh_derive          libavcodec/vvc/ps.c:1502
    #2 ff_vvc_decode_sh   libavcodec/vvc/ps.c:1528
    #3 slice_start        libavcodec/vvc/dec.c:857
    #4 decode_slice       libavcodec/vvc/dec.c:970
    #5 decode_nal_unit    libavcodec/vvc/dec.c:1023
    #6 decode_nal_units   libavcodec/vvc/dec.c:1070
    #7 vvc_decode_frame   libavcodec/vvc/dec.c:1213

0x509000000c84 is located 0 bytes after 4-byte region
allocated by thread T0 here: ... pps_bd
```

The 4-byte region is `row_bd` for a picture with `num_tile_rows == 1`; the read
of `row_bd[1]` (2-byte element) lands immediately past it.

---

## 4. Reproduction

### 4.1 Harness

The in-tree `tools/target_dec_vvc_fuzzer` was used unchanged. It feeds the input
to `avcodec_send_packet()` / `avcodec_receive_frame()` on the `vvc` decoder,
which is the same path a media player or transcoder takes.

### 4.2 Input

A crash artifact from an IBC-seeded campaign (495–4277 bytes; one example is
`vvc-oob-read.bin`, 1566 bytes). The seed set is
the JVET VVC conformance suite (`IBC_B_Tencent_2.bit`, `BUMP_A_2.bit`,
`CodingToolsSets_A_2.bit`).

```bash
./tools/target_dec_vvc_fuzzer crash-3e8e...a6bb6
```

Result: the ASan report in §3.3.

### 4.3 Corpus-wide confirmation

Twelve artifacts across the campaign reproduce the identical fault site:

| Lane | Fault | ASan type |
|---|---|---|
| ibc (12 artifacts) | `sh_slice_address` `ps.c:1383` | `READ of size 2` |

No other VVC crash signature was present, so this is a single root cause rather
than a family of independent defects.

### 4.4 Repair A/B

```diff
     } else {
+        /* Reject a slice address that does not name a real tile: tile_x and
+           tile_y index pps->col_bd[] / row_bd[], which hold only
+           num_tile_columns + 1 and num_tile_rows + 1 entries. */
+        if (slice_address >= pps->r->num_tile_columns * pps->r->num_tile_rows ||
+            slice_address + sh->r->sh_num_tiles_in_slice_minus1 >=
+                pps->r->num_tile_columns * pps->r->num_tile_rows)
+            return AVERROR_INVALIDDATA;
         int tile_x = slice_address % pps->r->num_tile_columns;
         int tile_y = slice_address / pps->r->num_tile_columns;
```

| Build | 12 crash artifacts | 32 conformance seeds |
|---|---|---|
| unmodified | 12 crash | 0 crash |
| repaired | **0 crash** | **0 crash** (32/32 decode) |

The repair rejects only out-of-range tile addresses; every legitimate
conformance stream still decodes.

---

## 5. Attacker model

**Proven**

* A crafted VVC bitstream with `pps_rect_slice_flag == 0` and an out-of-range
  `slice_address` causes an out-of-bounds heap read of `row_bd[]` / `col_bd[]` /
  `row_height_val[]` / `col_width_val[]` during slice-header derivation.
* This occurs before any frame reconstruction, i.e. as soon as the slice header
  is parsed.
* Twelve independent artifacts reproduce it; all are ordinary decoder inputs.

**Explicitly not claimed**

* This is a **read**, not a write. No memory corruption, no control-flow
  hijack, and no code execution was demonstrated.
* The over-read is 2 bytes per element at an index derived from a
  header-controlled value; whether it can be steered to leak useful data was
  not investigated.
* No claim is made about which downstream FFmpeg-based services are reachable
  from an untrusted bitstream beyond the decoder itself.

---

## 6. Deduplication

| Check | Result |
|---|---|
| Upstream `master` `libavcodec/vvc/ps.c` (fetched 2026-12-09) | `sh_slice_address()` **byte-identical** to the analysed tree; the `else` branch has no tile bound check |
| ffmpeg.org/security.html | no entry referencing VVC slice address or `row_bd` |
| GitHub security advisories for FFmpeg | no published advisory for `libavcodec/vvc` |
| In-tree `doc/` changelog | no entry for VVC tile address validation |

Not an already-fixed issue.

---

## 7. Impact assessment

| Field | Value |
|---|---|
| Title | FFmpeg VVC decoder out-of-bounds read in `sh_slice_address()` for non-rectangular slices |
| CWE | **CWE-125** (Out-of-bounds Read) [primary]; **CWE-129** (Improper Validation of Array Index) [secondary] |
| CVSS v3.1 | `AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:L` = **4.4** MEDIUM |
| Rationale | Local file / stream input; user must play or transcode the crafted file; out-of-bounds read with possible limited disclosure and crash; no write or code execution |
| Variant | If the decoder is driven by a network-facing service that accepts VVC streams without user interaction, the vector becomes `AV:N/.../UI:N` and the score rises; that deployment was not tested here |

---

## 8. Scope and limitations

* All work was performed on a single authorised research host against a locally
  built FFmpeg with the in-tree VVC fuzzer. No external service was contacted.
* Only the current master-equivalent source was executed; no release-branch
  back-port analysis was performed.
* The finding is a decoder-side read overflow reachable from an untrusted
  bitstream. Exploitation beyond crash/limited disclosure was not attempted.
