# Unauthenticated worker protocol wire counts remain unbounded after #308, causing remote OOM termination (CWE-770)

Upstream issue: https://github.com/b4rtaz/distributed-llama/issues/313

---

**Target:** b4rtaz/distributed-llama, `src/nn/nn-network.cpp` (`NnNetwork::serve`, `NnWorkerConfigReader::readNet`, `NnWorkerConfigReader::readNode`), current `main` at commit `a92737f02c45323155f7eb49cb638b3f8dab4b3e` (2026-12-25)
**CWE:** CWE-770 (Allocation of Resources Without Limits or Throttling)
**CVSS v3.1:** `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H = 7.5` (High)

## Summary

Commit `88e1cf3435a9` (fix for issue #308) added `if (nSockets == 0 || nodeIndex >= nSockets)` to `NnNetwork::serve()`, which stops the `nSockets = 0` NULL-pointer crash but imposes **no upper bound** on any handshake or configuration count. An unauthenticated peer can send `nSockets = 0xFFFFFFFF`, `hostLen = 0xFFFFFFFF`, or `nPipes = 0xFFFFFFFF` in `readNet()` and terminate the worker via an uncaught `std::bad_alloc`.

## Affected code

`src/nn/nn-network.cpp`:

```cpp
// :16-39  NnNetwork::serve()
root->read(&nSockets, sizeof(nSockets));
root->read(&nodeIndex, sizeof(nodeIndex));
if (nSockets == 0 || nodeIndex >= nSockets)
    throw NnTransferSocketException(0, "Invalid worker handshake");
...
std::unique_ptr<NnNetwork> network(new NnNetwork(nSockets));
// NnNetwork(nSockets) constructs three vectors of length nSockets:
// std::vector<NnSocket> sockets(nSockets), sentBytes(nSockets), recvBytes(nSockets)
...
for (NnUint i = 0; i < nNodes; i++) {
    root->read(&hostLen, sizeof(hostLen));
    std::unique_ptr<char[]> host(new char[hostLen]);   // :36, no bound
    root->read(host.get(), hostLen);
    root->read(&ports[i], sizeof(ports[i]));
}
```

```cpp
// :378-408  NnWorkerConfigReader::readNet()
network->read(ROOT_SOCKET_INDEX, &nPipes, sizeof(nPipes));
if (nPipes > 0) {
    config.pipes = new NnPipeConfig[nPipes]();         // :387, no bound
    config.nPipes = nPipes;
}
// :396-399 nPreSyncs is likewise unbounded
```

`NnWorkerConfigReader::readNode()` repeats the same pattern for `nBuffers` (read at `:418`, allocated at `:423`), `nSegments` (`:419` -> `:427`), `nSyncs` (`:441` -> `:446`), `nOps` (`:442` -> `:457`), and `opConfig->configSize` (read at `:465`, allocated at `:469`). Only wire strings (`readString`, `opName`) were bounded by PR #295 to `MAX_WIRE_STRING = 4096`.

The worker listens on `0.0.0.0:9990` by default and performs no authentication on the root handshake.

## Distinction from issue #308 / advisory 35

Issue #308 and advisory `35_distributed_llama_nsockets_null_write` covered **only** `nSockets = 0`: the empty `std::vector<NnSocket>` led to `sockets[0]` writing to a NULL pointer (`CWE-476`/`CWE-787`). Commit `88e1cf3435a9` fixed that zero/lower-bound case.

This report covers a different root cause and different fields: **missing upper bounds** on `nSockets`, `hostLen`, `nPipes`, `nPreSyncs`, `nBuffers`, `nSegments`, `nSyncs`, `nOps`, and `configSize`, resulting in arbitrary-sized heap allocation and `std::bad_alloc` termination. Advisory 35 §6 already recommended bounding `hostLen`; that recommendation was not implemented. No fix for these upper bounds has been applied as of `a92737f02c453`.

## Proof of concept

Verified on `main` at `a92737f02c453` (Linux x86-64, GCC 13.3, `make -j8 dllama`) with a 256 MiB virtual-memory cap to model Raspberry Pi / home-device deployments. `poc_worker_unbounded_alloc.py` provides all three stages:

1. `nSockets = 0xFFFFFFFF, nodeIndex = 0` (single 8-byte TCP payload):

```text
Listening on 0.0.0.0:19992...
⭕ The root node has connected
⭕ nNodes: -2
⭕ NodeIndex: 0
🚨 Critical error: std::bad_alloc
```

2. `nSockets = 2, nodeIndex = 0, hostLen = 0xFFFFFFFF` (single 12-byte payload):

```text
⭕ nNodes: 1
⭕ NodeIndex: 0
⭕ Socket[0]: accepted root node
⭕ Network is closed
🚨 Critical error: std::bad_alloc
```

3. Complete a minimal two-node handshake with a fake peer worker, then send ACK, `nBatches = 1, nNodes = 1`, `nPipes = 0xFFFFFFFF` to `readNet()`:

```text
fake_worker got workerIndex: 0
⭕ Network is initialized
⭕ Network is closed
🚨 Critical error: std::bad_alloc
worker alive: False
```

`app.cpp` catches `std::bad_alloc` under `runWorkerApp()` and prints `🚨 Critical error: std::bad_alloc`, then the worker exits and enters reconnect/retry rather than remaining available.

## Impact

Any unauthenticated host able to reach the worker port can repeatedly terminate a worker with 8-12 bytes (handshake stages) or a short fake-root handshake (configuration stages). In a distributed deployment, the root node cannot proceed until the worker is restarted, interrupting all inference requests sharing that worker. No credentials, model files, or user interaction are required.

## Suggested fix

Define explicit protocol upper bounds (e.g. `MAX_WORKERS = 256`, reuse `MAX_WIRE_STRING` or a dedicated `MAX_HOST_LEN` for `hostLen`, and cap configuration array counts / `configSize` against the model's actual pipe/op budget), validate all wire counts immediately after reading them and before any `new[]` or `std::vector` construction, and handle `std::bad_alloc` cleanly per connection rather than tearing down the worker.
