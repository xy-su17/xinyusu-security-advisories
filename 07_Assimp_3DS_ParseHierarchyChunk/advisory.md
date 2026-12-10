# assimp: uncontrolled memory allocation in `Discreet3DSImporter::ParseHierarchyChunk` — 36.5 GB reserved from a 1.3 KB file

**Date:** 2026-11-06
**Target:** assimp 6.0.5 — `code/AssetLib/3DS/3DSLoader.cpp`, affected code still present on current `master`
**Reporter:** Xinyu.Su — Information Engineering University, Zhengzhou, China (xinyu.su@zut.edu.cn)
**Status:** Reported privately 2026-11-06 through GitHub Security Advisory `GHSA-v9hv-fhg6-6qg7`; advisory state `triage`, no maintainer response as of 2026-12-10
**Classification:** CWE-789 (Memory Allocation with Excessive Size Value), with a CWE-190 (Integer Overflow or Wraparound) flavour
**CVSS v3.1:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H` = **6.5 Medium**

---

## 1. Summary

The 3DS importer reads a 32-bit keyframe count directly from the file and passes it to `std::vector::reserve()` without validating it against the remaining stream size (`3DSLoader.cpp:718`, `:761` and `:803`). A 1.3 KB `.3ds` file causes a single `malloc(36543567600)` — about 36.5 GB, a ~28-million-fold amplification — and a deterministic out-of-memory denial of service in any process that parses untrusted 3DS assets.

## 2. Details

Three animation-track branches in `code/AssetLib/3DS/3DSLoader.cpp` share the identical pattern. `numFrames` comes straight from `mStream->GetI4()` (an attacker-controlled `uint32_t`) and is passed to `reserve()` with no sanity check:

```cpp
// line 718 (position track, CHUNK_TRACKPOS):
l->reserve(numFrames);
for (unsigned int i = 0; i < numFrames; ++i) {

// line 761 (camera roll track, CHUNK_TRACKCAMROT):
const unsigned int numFrames = mStream->GetI4();
l->reserve(numFrames);

// line 803 (rotation track, CHUNK_TRACKROTATE):
const unsigned int numFrames = mStream->GetI4();
std::vector<aiQuatKey> *l = &mCurrentNode->aRotationKeys;
l->reserve(numFrames);
```

`numFrames` is never compared with the number of bytes actually left in the stream, although every iteration consumes at least 4 bytes (`GetI4()`), so a legitimate file can never declare more frames than `remaining_bytes / 4`. With `sizeof(aiQuatKey) == 24`, `reserve()` alone can request up to roughly 103 GB.

The parser is reached from the file structure alone — no API misuse is involved:

```text
ParseMainChunk()            3DSLoader.cpp:259
 -> ParseEditorChunk()      3DSLoader.cpp:288
  -> ParseKeyframeChunk()   3DSLoader.cpp:529
   -> ParseHierarchyChunk() 3DSLoader.cpp:718 / 761 / 803
```

Observed on an AddressSanitizer build with `allocator_may_return_null=1` and `soft_rss_limit_mb=1500`:

```text
==69467== ERROR: libFuzzer: out-of-memory (malloc(36543567600))
    #12 Assimp::Discreet3DSImporter::ParseHierarchyChunk(unsigned short)
        code/AssetLib/3DS/3DSLoader.cpp:718:12
    #13 Assimp::Discreet3DSImporter::ParseKeyframeChunk()
        code/AssetLib/3DS/3DSLoader.cpp:529:9
    #16 Assimp::Discreet3DSImporter::InternReadFile(...)
        code/AssetLib/3DS/3DSLoader.cpp:161:5
```

Without a memory cap the allocation either succeeds and the process is killed by the OOM killer, or `std::bad_alloc` escapes the importer and terminates the host process — `ReadFile()` does not catch `std::bad_alloc`.

## 3. Proof of concept

The 1,299-byte `poc.3ds` sample was attached to the private advisory `GHSA-v9hv-fhg6-6qg7` and is intentionally not mirrored here while the advisory is unpublished; it is retrievable by the assimp maintainers and by the reporter from that advisory. It is a minimal file following

```text
MAIN3DS (0x4D4D) -> EDIT3DS (0x3D3D) -> KEYF3DS (0xB000) -> TRACK (position)
```

whose position track declares `numFrames = 0x5AC3E80A`, i.e. `36543567600 / sizeof(aiQuatKey) = 1522648650` frames, with a stream far smaller than `numFrames * 4` bytes.

Run it through any code path that parses untrusted `.3ds` files:

```text
$ assimp info poc.3ds
```

or through the assimp fuzzer harness:

```text
$ ASSIMP_FMT=3ds ./fz_import -runs=1 poc.3ds
```

Expected: a single `malloc(36543567600)` (~36.5 GB) from `3DSLoader.cpp:718`, terminating the process with out-of-memory (OOM kill, or `std::bad_alloc` escaping `ReadFile`).

## 4. Impact

A file-provided 32-bit value drives an unbounded `reserve()`; 1.3 KB of input demands 36.5 GB in one allocation (~28-million-fold amplification).

Any pipeline, converter, upload-preview service or game toolchain that opens user-supplied `.3ds` files with assimp ≤ 6.0.5 is affected. On memory-constrained asset-processing workers or containers the process is killed immediately and repeatably — a cheap, high-amplification remote denial of service. Values near `UINT32_MAX` additionally make the subsequent per-frame loop read far past the chunk, so the same root cause also surfaces as a heap-buffer-overflow on builds with an allocation cap.

## 5. Remediation

Bound the declared count by what the stream can actually hold:

```cpp
const unsigned int numFrames = mStream->GetI4();
const size_t remaining = mStream->GetRemainingSize();
if (numFrames > remaining / 4) {
    throw DeadlyImportError("3DS: animation track declares more frames "
                            "than the file can contain");
}
l->reserve(numFrames);
```

The same `reserve(untrusted_count)` pattern occurs three times in this function (lines 718, 761, 803); a single guarded helper fixes all three.

## 6. Disclosure timeline

| Date | Event |
|------|-------|
| 2026-11-06 | Reported privately to the assimp maintainers via GitHub Security Advisory `GHSA-v9hv-fhg6-6qg7` |
| 2026-12-10 | Advisory still in `triage`; no maintainer response or comment (34 days) |
| 2027-02-04 | Disclosure deadline (90 days after report) if no fix or response is provided |

## 7. Credit

Discovered and documented by Xinyu.Su ([xy-su17](https://github.com/xy-su17)).
