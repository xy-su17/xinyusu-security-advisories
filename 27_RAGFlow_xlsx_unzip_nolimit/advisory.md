# RAGFlow — XLSX parser has no effective decompression size limit: a few-MB workbook exhausts process memory (CWE-409 / CWE-400)

**Date:** 2026-12-10
**Target:** `infiniflow/ragflow` v1.1.0 (Go backend, `infiniflow/ragflow:v1.1.0`), `internal/parser/parser/xlsx_parser.go:152` and three sibling call sites
**Reporter:** Xinyu.Su — Information Engineering University, Zhengzhou, China (xinyu.su@zut.edu.cn)
**Status:** New. Unfixed as of 2026-12-11. No matching CVE, GHSA, or OSV record found.

---

## 1. Summary

RAGFlow parses user-uploaded `.xlsx` files through `excelize.OpenReader(bytes.NewReader(data))` **without `excelize.Options`**, so excelize defaults apply: up to `1000 << 24` ≈ **16.8 GB** decompressed size across all parts, with parts ≤ 16 MB kept entirely in process memory. A valid, highly compressible workbook of a few MB therefore makes the single Go process (`ragflow_server`, serving both HTTP API and ingestion workers) allocate gigabytes within seconds. Measured amplification: **6.14 MB → 3368 MB peak RSS in 5.2 s (549×)**; `0.49 MB → 293 MB (598×)`. The container runs with no memory limit, so one upload + parse request is enough to trigger the host OOM killer and take down the instance and co-located containers.

---

## 2. Affected component

| Item | Value |
|---|---|
| Product | infiniflow/ragflow |
| Version | v1.1.0 (first stable Go backend tag; earlier versions not individually verified) |
| Component | `internal/parser/parser/xlsx_parser.go:152`, `internal/ingestion/component/tag_source.go:539`, `internal/agent/component/excel_processor.go:294` and `:348` |
| Fault | `excelize.OpenReader` called with no `excelize.Options` on all four sites |
| Weakness | CWE-409 (Improper Handling of Highly Compressed Data), CWE-400 (Uncontrolled Resource Consumption) |

---

## 3. Root cause

### 3.1 Four unguarded call sites

```
internal/parser/parser/xlsx_parser.go:152        f, err := excelize.OpenReader(bytes.NewReader(data))
internal/ingestion/component/tag_source.go:539   f, err := excelize.OpenReader(bytes.NewReader(data))
internal/agent/component/excel_processor.go:294  f, err := excelize.OpenReader(bytes.NewReader(raw))
internal/agent/component/excel_processor.go:348  f, err := excelize.OpenReader(bytes.NewReader(b))
```

None passes `excelize.Options`, so excelize uses:

| Option | Default | Effect |
|---|---|---|
| `UnzipSizeLimit` | `1000 << 24` ≈ 16.8 GB | sum of declared decompressed sizes of all parts |
| `UnzipXMLSizeLimit` | `1 << 24` = 16 MB | parts ≤ 16 MB are read whole into memory (`fileList map[string][]byte`, no `io.LimitReader`) |

Parts larger than 16 MB are spilled to `/tmp` up to the same 16.8 GB total — a second, independent disk-fill vector for the host disk shared with MySQL/Elasticsearch.

### 3.2 The repository's own protections elsewhere show the omission

| Location | Existing protection |
|---|---|
| `internal/parser/parser/docx_toc_field.go:46` | rejects `UncompressedSize64 > 64<<20` |
| `internal/parser/parser/epub_parser.go:680-690` | `io.ReadAll(io.LimitReader(f, maxBytes+1))` |
| `internal/ingestion/component/pdf_vision_dispatch.go:100,2994` | 2 GB cap, rejects oversized parts |
| `internal/deepdoc/native/image.go:44-59` | `checkImageBounds` against raster bombs |
| **xlsx path (this report)** | **none** |

### 3.3 Amplifiers

- `ragflow_server` is a single process serving both the HTTP API and ingestion workers; a Go heap spike affects the whole instance.
- The default container has `HostConfig.Memory = 0` (no limit). The host OOM killer may also reap co-located MySQL/Elasticsearch/Kvrocks containers.
- The upload cap is 128 MB (`DefaultMaxDocumentUploadBytes`), far above the few MB required.
- Parsing is asynchronous; the attacker does not need to wait, and repeated submission keeps the instance down.
- Forging ZIP declared sizes is not a viable bypass: Go 1.27.4 `archive/zip` truncates reads at the declared size (verified: `copied:75, unexpected EOF`), so lowering `Options` is sufficient.

---

## 4. Proof of concept

### 4.1 Sample generation (`pocs/make_xlsx_bomb.py`)

Generates a structurally valid workbook (`[Content_Types].xml`, `_rels`, `xl/workbook.xml`, N worksheets), each worksheet 14 MB decompressed (below the 16 MB spill threshold) filled with highly compressible inline strings.

```bash
python3 make_xlsx_bomb.py 100 14 bomb100.xlsx
# parts=100, decompressed=1400MB, compressed=6.14MB, amplification=228x
```

### 4.2 Isolated measurement (`pocs/probe.go`, Go 1.27.4 + excelize v2.11.1 matching `go.mod`)

```bash
go build -o probe probe.go
./probe test8.xlsx     # 8 parts / 0.49 MB
./probe bomb100.xlsx   # 100 parts / 6.14 MB
```

Measured (`VmHWM` from `/proc/self/status`):

| Sample | Input | Decompressed | Peak RSS | Time | Amplification |
|---|---:|---:|---:|---:|---:|
| `test8.xlsx` | 0.49 MB | 112 MB | **293 MB** | <1 s | 598× |
| `bomb100.xlsx` | 6.14 MB | 1400 MB | **3368 MB** | 5.2 s | **549×** |

Linear extrapolation with the same generator: 20 MB input → ~11 GB peak; 30 MB → ~16.5 GB (larger than the 15 GB test host).

### 4.3 End-to-end on a live instance

Self-registered normal account (self-registration is enabled by default, `registerEnabled=true`):

```bash
POST /api/v1/datasets              {"name":"poc","parse_type":1,"parser_id":"naive"}
POST /api/v1/datasets/{ds}/documents   -F file=@test8.xlsx
POST /api/v1/datasets/{ds}/documents/parse   {"document_ids":["{doc}"]}
docker exec ragflow-server grep VmHWM /proc/1/status
```

`ragflow_server` (PID 1) `VmHWM` rose from **421 MB → 837 MB (+416 MB) within 4 s** of triggering parse of the 0.49 MB sample; with `bomb100.xlsx` the same path adds ~3.3 GB. Go retains the heap high-water mark for reuse (997 MB observed resident afterwards).

---

## 5. Impact

- Any low-privileged tenant account (self-registerable) can make the whole RAGFlow instance OOM with one few-MB upload + parse request; all tenants' API becomes unavailable.
- Unbounded container + single-process architecture allows the OOM killer to also kill co-located service containers.
- No confidentiality or integrity impact (`C:N/I:N`).

**CVSS 3.1:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = **6.5 (Medium)**

---

## 6. Fix

Pass explicit limits at all four call sites:

```go
f, err := excelize.OpenReader(bytes.NewReader(data), excelize.Options{
    UnzipSizeLimit:    256 << 20, // same order as the upload cap
    UnzipXMLSizeLimit: 16 << 20,
})
```

Additionally:

1. Centralize a `SpreadsheetMaxBytes()` budget next to the existing `media.ImageMaxBytes()` abstraction and inject it via `parser_config`.
2. Run parsing in a memory-limited process/container (`RLIMIT_AS` or cgroup); the repo already has a 512 MB sandbox precedent in `internal/agent/sandbox/local.go:67`.
3. Bound `/tmp` usage for `unzipToTemp` parts (quota or lower limit) so the spill path cannot fill the shared host disk.

---

## 7. Deduplication notes

- OSV (`ragflow` PyPI / Go) and GitHub Advisory search (`affects=infiniflow/ragflow`) returned 0 records on 2026-12-10/11.
- No public report found for excelize default limits in RAGFlow.
