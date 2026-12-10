# PoC sample — not mirrored

The triggering input for this advisory is the 1,299-byte `poc.3ds` attached to
the private GitHub Security Advisory `GHSA-v9hv-fhg6-6qg7`
(`https://github.com/assimp/assimp/security/advisories/GHSA-v9hv-fhg6-6qg7`).

It is deliberately **not** copied into this repository while the advisory is
still `triage`: GitHub does not expose advisory attachments through its REST
API, and re-creating the binary from the description below would produce a
file that has not been verified to hit the same code path, which is worse than
shipping none.

Reporter and assimp maintainers can download the original from the advisory
page. Anyone else can rebuild an equivalent input from the structure:

```text
MAIN3DS  id=0x4D4D  len = 6 + inner
  EDIT3DS  id=0x3D3D  len = 6 + inner
    KEYF3DS  id=0xB000  len = 6 + inner
      TRACK (position)  id per 3DSLoader.h, CHUNK_TRACKPOS
        numFrames = 0x5AC3E80A     ; 1522648650 frames
        ... remain far shorter than numFrames * 4 bytes
```

`reserve(numFrames)` with `sizeof(aiVectorKey) == 24` yields
`1522648650 * 24 = 36543567600` bytes, the allocation recorded in the advisory.
