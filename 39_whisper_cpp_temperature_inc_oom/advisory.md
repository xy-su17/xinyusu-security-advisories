# whisper.cpp v1.9.6 — tiny `temperature_inc` causes unbounded loop, permanent inference mutex lock and OOM in `whisper-server`

- **Project**: `ggml-org/whisper.cpp` (C/C++)
- **Version / Commit**: v1.9.6, `c331e9ca30b539cb5104150cabd654b6d6cd011c` (2026-12-11), no official patch
- **Component**: `examples/server/server.cpp:589` (`std::stof`), `:833` (`whisper_mutex`), `src/whisper.cpp:7048-7050` (`temperatures` loop)
- **CWE**: CWE-835 (Loop with Unreachable Exit Condition), CWE-400 (Uncontrolled Resource Consumption); exposure factor CWE-306
- **CVSS v3.1**: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` = **7.5 High**
- **Scoring rationale**: Network-reachable unauthenticated HTTP endpoint, single multipart request permanently blocks all lock-holding endpoints (`/inference`, `/load`) and grows memory until OOM kill (A:H); no confidentiality or integrity impact (S:U, C:N/I:N).
- **Impact scope**: Availability DoS only; no information disclosure or code execution claimed.

## Repro summary

Release build of `whisper-server` with `models/for-tests-ggml-tiny.bin` and `samples/jfk.wav`:
- Baseline `/inference -F file=@samples/jfk.wav` → `200 {"text":""}`
- Attack `POST /inference -F file=@samples/jfk.wav -F temperature_inc=0.000000000000000001` → curl 8s timeout (rc=28)
- RSS: 85,296 kB → 2,881,152 kB (immediately after 8s client disconnect) → 4,587,740 kB (~13s later); process stays alive and keeps consuming memory
- During lock: `/health` → `200 {"status":"ok"}` (no mutex), `/load` and `/inference` → 5s timeout

Full evidence: `evidence/repro_w02.txt`; PoC: `pocs/poc_w02_temperature_inc.sh`; issue text: `submission/GitHub_Issue_whisper_w02.md`.

## Dedup & status

GitHub issue search (`temperature_inc`, `infinite loop`, `unauthenticated`) and CVE/NVD/VulDB checked on 2026-12-29: no prior report for this root cause. CVE-2026-150756 (#4213, negative `offset_t` OOB) and #4256 are a different attack surface.

- Upstream issue: https://github.com/ggml-org/whisper.cpp/issues/4286 (submitted 2026-12-29, open, 0 comments)
- VulDB: pending; to be submitted with issue #4286 as public reference after the coordination waiting period.
- GitHub advisory repo: `39_whisper_cpp_temperature_inc_oom`; tracking sheet row 40 (seq 39).
