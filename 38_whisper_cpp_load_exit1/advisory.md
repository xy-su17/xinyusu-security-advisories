# whisper.cpp v1.9.6 — unauthenticated arbitrary local file load in `/load` terminates the server process (`exit(1)`)

- **Project**: `ggml-org/whisper.cpp` (C/C++)
- **Version / Commit**: v1.9.6, `c331e9ca30b539cb5104150cabd654b6d6cd011c` (2026-12-11), no official patch
- **Component**: `examples/server/server.cpp:1186-1227`, `whisper-server`
- **Location**: `server.cpp:1197` (`model` field), `:1198` (`is_file_exist`), `:1208` (`whisper_free(ctx)`), `:1211` (`whisper_init_from_file_with_params`), `:1216` (`exit(1)`); CORS `*` at `:744`
- **CWE**: CWE-73 (External Control of File Name or Path), CWE-754 (Improper Check for Unusual or Exceptional Conditions); exposure factor CWE-306
- **CVSS v3.1**: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` = **7.5 High**
- **Scoring rationale**: Network-reachable unauthenticated HTTP endpoint, no special conditions or user interaction, single request permanently terminates the service process (A:H); no confidentiality or integrity impact (S:U, C:N/I:N).
- **Impact scope**: Availability DoS only; no information disclosure is claimed (the server can only read files already accessible to its own process and has no content echo channel).

## Repro summary

Release build of `whisper-server` with `models/for-tests-ggml-tiny.bin`:
- `POST /load -F "model=models/for-tests-ggml-tiny.bin"` → `200 Load was successful!`
- `POST /load -F "model=/etc/hosts"` → `curl: (52) Empty reply from server`, process `poll=1`; log `invalid model data (bad magic)` → `error: model init  failed, no model loaded must exit`
- `GET /health` → `curl: (7) Failed to connect`

Full evidence: `evidence/repro_w01.txt`; PoC: `pocs/poc_w01_load_exit1.sh`; issue text: `submission/GitHub_Issue_whisper_w01.md`.

## Dedup & status

GitHub issues/CVE/GHSA checked on 2026-12-29: no prior report for `/load` + `exit(1)`. #4197/#4257 are feature requests to add `--api-key`, not vulnerability reports. W-03 (VAD `str_len`) was dropped as duplicate of Hugging Face `EnigmaConsultant/whisper-cpp-vad-uncaught-exception` and is not part of this archive.

- Upstream issue: https://github.com/ggml-org/whisper.cpp/issues/4285 (submitted 2026-12-29, open, 0 comments)
- VulDB: pending; to be submitted with issue #4285 as public reference after the coordination waiting period.
- GitHub advisory repo: `38_whisper_cpp_load_exit1`; tracking sheet row 39 (seq 38).
