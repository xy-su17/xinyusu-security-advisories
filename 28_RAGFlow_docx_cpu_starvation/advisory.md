# RAGFlow — ingestion pipeline has no per-document CPU/time budget: an 8 MB text document monopolizes the serial worker for 20+ minutes and stop/delete are not honored (CWE-400)

**Date:** 2026-12-11
**Target:** `infiniflow/ragflow` v1.1.0 (Go backend, `infiniflow/ragflow:v1.1.0`), ingestion/chunking pipeline (`internal/ingestion`, `internal/parser`, `ingestion_task`)
**Reporter:** Xinyu.Su — Information Engineering University, Zhengzhou, China (xinyu.su@zut.edu.cn)
**Status:** New. Unfixed as of 2026-12-11. No matching CVE, GHSA, or OSV record found.

---

## 1. Summary

A normal, well-formed document containing a single 8 MB unsegmented text block makes RAGFlow's ingestion worker run at **~100% CPU for more than 20 minutes** without completing, while a control document completes in ~12 s (time amplification ≥ 150×). The failure is **format-independent**: a plain `.txt` file of 8 MB single-line text reproduces the same stall at progress 0.4, proving the hot path is the post-parse chunking/tokenization stage, not the DOCX parser. The ingestion worker is **serial**, so one slow task blocks every queued document (all subsequent tasks remain `SCHEDULED`). Cancellation is not honored: `POST /documents/stop` returns success and flips the status, while the goroutine keeps spinning at full CPU. The task is persisted in `ingestion_task` as `RUNNING`, so restarting the container replays it. Any self-registered tenant account can trigger this with a sub-0.1 MB compressed upload.

---

## 2. Affected component

| Item | Value |
|---|---|
| Product | infiniflow/ragflow |
| Version | v1.1.0 (Go backend) |
| Component | Document ingestion pipeline: `internal/ingestion` worker + `internal/parser` chunking stage |
| Weakness | CWE-400 (Uncontrolled Resource Consumption) |

---

## 3. Root cause and evidence

### 3.1 No per-document CPU/wall-clock budget; degenerate chunking on long unsegmented text

Observed stages/measurements:

| # | Sample | On-disk size | Text size | Progress when stalled | Observation |
|---|---|---:|---:|---|---|
| 1 | `docx_8.docx` (single 8 MB 'A' paragraph) | 0.06 MB | 8 MB | 0.4 | container CPU 100%, **>20 min** without completing |
| 2 | `pptx_8.pptx` (single slide, 8 MB 'A') | 36 KB | 8 MB | 0.8 | CPU 100%, >5 min |
| 3 | `txt_8.txt` (single-line 8 MB 'A') | 8 MB | 8 MB | 0.4 | CPU 100%, progress unmoved for 96 s |
| 4 | `docx_small.docx` (control) | ~12 KB | ~30 B | — | parses in **~12 s** (fails at 0.8 only because no embedding model is configured, as expected) |

- Row 3 (plain text, no office parser involved) reproduces the same stall, so the root cause is the generic Parser/Chunker stage processing an over-long unsegmented token, not a specific format backend.
- Row 2 reaches progress 0.8 (text extraction done) before stalling, confirming the stall is after office parsing.
- The DOCX backend (`office_oxide`, Rust) does reject grossly oversized input (a 120 MB single-paragraph docx returns `parse error`), so the missing control is not input size but **runtime budget/deadline** — 8 MB already burns 20+ minutes.
- Memory stays flat: `VmRSS` ~1.3–1.4 GB vs ~1.0 GB baseline (+300–400 MB); the resource consumed is **CPU time**, not memory.

### 3.2 Serial worker starvation

The ingestion worker processes tasks serially. While the 8 MB task runs, four additional uploaded documents remain `SCHEDULED` indefinitely.

### 3.3 Cancellation and deletion are not effective; state replays across restarts

- `POST /api/v1/datasets/{ds}/documents/stop` returns success and changes the document status to `STOPPING`, but the parsing goroutine keeps consuming ~100% CPU for at least one minute after the call.
- `DELETE /api/v1/datasets/{ds}/documents {"ids":[...]}` returned `{"deleted":0}` and the task kept running.
- The task is persisted in `ingestion_task` with status `RUNNING`. After `docker restart`, the task was replayed about 5 s after startup (CPU back to 100%). Setting `document.status` to failure did not help; only `UPDATE ingestion_task SET status='FAILED' WHERE status='RUNNING'` stopped it.
- On the tested instance, 13 documents had accumulated in `RUNNING` state (`status=1`), the oldest from 2026-12-10; every restart replays them.

---

## 4. Proof of concept

1. Generate the DOCX (real python-docx structure is required; hand-built minimal OOXML is rejected by `office_oxide`):

```python
import docx
d = docx.Document()
d.add_paragraph("A" * 8 * 1024 * 1024)   # ≈0.06 MB compressed
d.save("/tmp/docx_8.docx")
```

Plain-text equivalent:

```bash
python3 -c "open('/tmp/txt_8.txt','w').write('A' * 8 * 1024 * 1024)"
```

2. Register a normal account (self-registration `registerEnabled=true` by default), create a dataset, upload the file, trigger parse:

```bash
POST /api/v1/datasets {"name":"poc","parse_type":1,"parser_id":"naive"}
POST /api/v1/datasets/{ds}/documents  -F file=@docx_8.docx
POST /api/v1/datasets/{ds}/documents/parse {"document_ids":["<doc>"]}
docker stats <ragflow-container>      # CPU ≈100% for 20+ minutes
```

3. Control: a 30-byte-paragraph DOCX finishes parsing in ~12 s.
4. Queue starvation: upload four more documents while the task runs — all remain `SCHEDULED`.
5. Fake cancel: `POST .../documents/stop {"document_ids":["<doc>"]}` returns success and status `STOPPING`; CPU stays ≈100% for ≥1 minute.
6. Restart replay: `docker restart` → CPU returns to ~100% within seconds.

---

## 5. Impact

- Any low-privileged tenant account (self-registration enabled by default; upload cap 128 MB) can saturate the shared serial ingestion worker with a sub-0.1 MB compressed upload; all tenants' document ingestion is blocked for 20+ minutes per task.
- The blocking state persists across restarts and cannot be cleared through the API; an administrator must edit `ingestion_task` in the database to recover.
- Availability impact only; no confidentiality or integrity impact.

**CVSS 3.1:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = **6.5 (Medium)**

---

## 6. Fix

1. Enforce a per-document parse deadline (e.g. 60 s) propagated through `ctx` into Parser/Chunker; the code already has `ctx.Err()` checkpoints but coverage is incomplete (hence the fake cancel). Honor cancellation promptly and mark the task `FAILED` on timeout.
2. Budget the decompressed body size before parsing (same abstraction as `media.ImageMaxBytes()`), and document/align the `office_oxide` rejection threshold.
3. Make ingestion workers concurrent and/or queue per tenant so one slow task cannot starve all tenants.
4. Profile and fix the degenerate chunking/tokenization behavior on long unsegmented text at stage 0.4.
5. Make stop/delete actually cancel the running goroutine and remove/park the persisted `ingestion_task`, so restart does not replay a `RUNNING` task.

---

## 7. Deduplication notes

- GitHub Advisory search (`affects=infiniflow/ragflow`) returned 0 records; no public report found for ingestion CPU starvation in RAGFlow on 2026-12-11.
- Distinct from the sibling XLSX decompression report (27): this is a CPU-time/queueing defect reachable with plain text and DOCX alike.
