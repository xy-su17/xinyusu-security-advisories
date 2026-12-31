# distributed-llama — unauthenticated worker configuration accepts inconsistent `NnSize3D` sizes, causing remote heap buffer overflow (CWE-787/122)

**Date:** 2026-12-31
**Target:** b4rtaz/distributed-llama, `src/nn/nn-network.cpp` (`NnWorkerConfigReader::readNet` / `readNode`, `NnNetworkNodeSynchronizer::sync`, `syncWithRoot`), `src/nn/nn-executor.cpp` (`NnNetExecution::NnNetExecution`), `src/nn/nn-cpu-ops.cpp` (`OP_EMBEDDING`), current `main` at commit `a92737f02c45323155f7eb49cb638b3f8dab4b3e` (2026-12-25)
**Reporter:** Xinyu.Su — Information Engineering University, Zhengzhou, China (xinyu.su@zut.edu.cn)
**Status:** Reported upstream as issue #314 (2026-12-31). No upstream fix as of 2026-12-31. No CVE/GHSA assigned.

---

## 1. Summary

`dllama worker` treats the first TCP peer that connects as the root node and
reads `NnSize3D` structures from it verbatim. `NnSize3D` carries both logical
dimensions (`x/y/z`) and precomputed byte sizes (`nBytes`, `nBytesXY`), and the
worker never checks that they agree. `NnNetExecution` allocates each pipe with
`size.nBytes`, while the node synchronizer and CPU ops derive access lengths
from `size.x` via `getBytes()`. A fake root that sets `nBytes` small and `x`
large makes the worker read an arbitrary-length, attacker-controlled payload
from the socket straight into an undersized heap buffer (CWE-787 / CWE-122).

## 2. Affected component

| Item | Value |
|---|---|
| Product | b4rtaz/distributed-llama |
| Component | `src/nn/nn-executor.cpp` (`NnNetExecution::NnNetExecution`, `:9-22`), `src/nn/nn-network.cpp` (`readNet` `:378-408`, `readNode` `:410-478`, `sync` `:262-285`, `syncWithRoot` `:194-219`), `src/nn/nn-cpu-ops.cpp` (`embeddingForward_F32_F32_F32`, `:1241-1255`) |
| Entry point | `runWorkerApp()` (`src/app.cpp:346-362`) → `NnNetwork::serve()` → `readNet()` / `readNode()` → `NnNetExecution` |
| Default listener | `0.0.0.0:9990` (`src/app.cpp:53-54`) |
| Version | current `main` (commit `a92737f02c45`, 2026-12-25) |
| Authentication | none; first TCP connection is accepted as the root node |
| Impact | remote heap buffer overflow with attacker-controlled content and length; worker crash, memory corruption, potential code execution |
| CWE | CWE-787 (Out-of-bounds Write) / CWE-122 (Heap-based Buffer Overflow); root cause CWE-20 (Improper Input Validation) |
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H = 9.8` (Critical) |

## 3. Root cause

```cpp
// src/nn/nn-core.hpp:12-20
typedef struct {
    NnFloatType floatType;
    NnUint z;
    NnUint y;
    NnUint x;
    NnSize length;
    NnSize nBytes;
    NnSize nBytesXY;
} NnSize3D;
```

```cpp
// src/nn/nn-network.cpp:392  readNet(): 40-byte struct taken from the socket, no validation
network->read(ROOT_SOCKET_INDEX, &pipeConfig->size, sizeof(pipeConfig->size));
// src/nn/nn-network.cpp:432  readNode(): same for every buffer
network->read(ROOT_SOCKET_INDEX, &bufferConfig->size, sizeof(bufferConfig->size));
```

```cpp
// src/nn/nn-executor.cpp:18  allocation uses nBytes
NnByte *pipe = new NnByte[pipeConfig->size.nBytes];
std::memset(pipe, 0, pipeConfig->size.nBytes);
```

```cpp
// src/nn/nn-network.cpp:269  sync length uses x
NnSize batchBytes = getBytes(pipeConfig->size.floatType, pipeConfig->size.x);
...
syncWithRoot(network, nodeConfig->nodeIndex, pipeBatch, batchBytes, nThreads, threadIndex);
// src/nn/nn-network.cpp:213-217  worker branch: reads root bytes directly into the pipe
NnSocketIo ios;
ios.data = buffer;
ios.size = nBytes;
ios.socketIndex = 0; // root
network->readMany(1, &ios);
```

The same mismatch is reachable through op execution:
`src/nn/nn-cpu-ops.cpp:1242-1251` (`embeddingForward_F32_F32_F32()`):

```cpp
NnSize dimSize = getBytes(F_32, context->outputSize.x);
...
copy_UNK(context->output[batchIndex], &context->weight[token * dimSize], dimSize, ...);
```

Here the destination output buffer was allocated from `nBytes`, the copy length
comes from `x`, and the source weight row is supplied by the root through
`NnWorkerWeightReader::read()` (`src/nn/nn-network.cpp:594-623`).

Related unchecked index fields (`resolvePointer()` indexing
`buffers[pointerIndex]` / `pipes[pointerIndex]` at `src/nn/nn-cpu.cpp:166-215`,
`syncConfig->pipeIndex` at `src/nn/nn-network.cpp:449`, and per-op
`*BufferIndex` fields) are the same class of missing validation but are not
needed for this PoC.

## 4. Proof of concept

Verified on `main` at `a92737f02c453` (macOS x86-64, Apple clang 11, unmodified
tree):

```sh
make -j4 dllama CXXFLAGS="-std=c++11 -O1 -g -mavx2 -mfma -mf16c -include string -include cstdio -include cstdint"
./dllama worker --port 19999
python3 pocs/poc_fakeroot_sync_overflow.py 127.0.0.1 19999 64 4096
```

`poc_fakeroot_sync_overflow.py` opens one TCP connection, completes the worker
handshake as node 0 (`nSockets=1, nodeIndex=0`), sends `nBatches=1, nNodes=2,
nPipes=1` with pipe 0 declared as `{F32, z=1, y=1, x=1024, nBytes=64}`, then a
node with one segment containing a single `SYNC_WITH_ROOT` sync on pipe 0 and
no ops, ends weight transfer, sends a control packet with `batchSize=1`, and
finally sends 4096 bytes of `B`.

| pipe `nBytes` | `size.x` | bytes read by sync | worker |
|---|---|---|---|
| 4096 | 1024 | 4096 | alive (consistent config) |
| 64 | 1024 | 4096 | SIGSEGV (rc -11) |
| 64 | 128 | 512 | SIGSEGV (rc -11) |
| 64 | 32 | 128 | SIGSEGV (rc -11) |

macOS crash reports from the same build place the fault inside the sync read
path (`NnSocket::readMany <- transferMany <- syncWithRoot <-
NnNetworkNodeSynchronizer::sync <- executorThreadHandler <- NnExecutor::forward
<- runWorkerApp`) and, in another run, during teardown of the corrupted
executor (`default_delete<NnDevice> <- ~vector<NnExecutorDevice> <-
runWorkerApp`). Both are consistent with a 4096-byte write into a 64-byte heap
buffer.

Controlled-content variant:

```sh
python3 pocs/poc_fakeroot_heap_overflow.py 127.0.0.1 19999 64
```

Declares an `OP_EMBEDDING` op whose output buffer is `{x=1024, nBytes=64}` with
a `{y=1, x=1024}` weight, sends a 4096-byte `A` row as that weight, and triggers
`forward()`; the worker exits via SIGABRT (134). Running the same script with
`out_nbytes=4096` (consistent sizes) leaves the worker alive.

Log: `evidence/worker_config_heap_overflow_macos.log`.

## 5. Impact

Any unauthenticated host able to reach the worker port can overwrite worker
heap memory past a 64-byte allocation with attacker-chosen bytes, up to an
attacker-chosen length (`getBytes(F_32, x) = 4 * x`, unconstrained). The worker
crashes and the root node's distributed inference aborts; repeatable per
connection. Since both content and length are attacker-controlled in a
long-running process, this is a heap corruption primitive with potential for
further exploitation, not only denial of service. No credentials, model file,
or user interaction are required.

## 6. Fix

1. Never trust derived sizes from the wire: for every `NnSize3D` read in
   `readNet()` / `readNode()`, recompute with overflow checks
   (`nBytes == getBytes(floatType, x) * y * z`,
   `nBytesXY == getBytes(floatType, x) * y`) and reject mismatches. Better,
   transmit only `floatType/z/y/x` and build `NnSize3D` on the worker with a
   checked constructor.
2. In `NnNetworkNodeSynchronizer::sync()`, bound the transfer by the allocation
   (`(batchIndex + 1) * batchBytes <= pipeConfig->size.nBytes`), or use `nBytes`
   rather than a re-derived length.
3. In `resolvePointer()` and segment/op setup, validate `pointerIndex < nBuffers`
   / `< nPipes`, `pipeIndex < nPipes`, `opConfig->code < N_OP_CODES`,
   `configSize` against the expected config struct, and every `*BufferIndex`
   against `nBuffers`.
4. Validate the whole configuration in `runWorkerApp()` before any allocation or
   executor construction.

## 7. Dedup / disclosure notes

* Issue #308 (advisory `35_distributed_llama_nsockets_null_write`) covered only
  `nSockets = 0`; this report uses a valid `nSockets = 1, nodeIndex = 0`
  handshake and passes through a different root cause.
* Issue #312 (advisory `40_distributed_llama_http_content_length_oom`) is in
  `dllama-api`'s HTTP parser; different binary and code path.
* Issue #313 (advisory `41_distributed_llama_worker_unbounded_alloc`) reports
  oversized allocations from unbounded counts. This report uses
  `nPipes = 1, nBuffers = 0, nSegments = 1`; capping all counts does not fix
  the size-field mismatch.
* PR #311 affects `dllama-api` request handling only.
* Upstream issue: https://github.com/b4rtaz/distributed-llama/issues/314
* Evidence notes: local macOS toolchain lacked a working ASan runtime, so
  verification used the default build plus system crash reports; the vulnerable
  paths are plain `recv`/`readMany` and `memcpy`, independent of platform.

## 8. Files

* `pocs/poc_fakeroot_sync_overflow.py` — minimal fake-root sync overflow PoC
* `pocs/poc_fakeroot_heap_overflow.py` — `OP_EMBEDDING` controlled-content overflow PoC
* `evidence/worker_config_heap_overflow_macos.log` — control vs overflow runs and crash stacks
* `submission/issue-314.md` — report as submitted upstream
