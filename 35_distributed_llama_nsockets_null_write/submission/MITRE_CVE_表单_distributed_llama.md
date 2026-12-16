# MITRE CVE Services 请求表单填写（b4rtaz/distributed-llama）

说明：与序号 32/33/34 同一套 CVE Services 请求表单。本条是**远程未认证 DoS**，CVSS 7.5（High），与之前本地模型文件的 5.5 不同。提交后 MITRE 预分配编号填在页面顶部。

---

## 1. 顶部 / Header

| 字段 | 填写 |
|---|---|
| State | `PUBLISHED` 或保持默认 `RESERVED` 直到公开 |
| Requestor | `xinyu.su@zut.edu.cn` |
| Organization | `Information Engineering University, Zhengzhou, China` |
| CVE | 提交后系统预分配（`CVE-2026-XXXXXXX`），不用自己填 |

## 2. Description（英文，可直接粘贴；不含 PoC 脚本与完整 ASan 日志）

```
b4rtaz/distributed-llama is a distributed LLM inference engine. Its worker
process listens on 0.0.0.0:9990 by default and performs an unauthenticated
TCP handshake in NnNetwork::serve() (src/nn/nn-network.cpp). The first wire
field, nSockets (uint32_t), is read from the socket and used without a lower
bound:

    readSocket(rootSocketFd, &nSockets, sizeof(nSockets));
    NnUint nNodes = nSockets - 1;
    std::vector<NnSocket> sockets(nSockets);
    sockets[0].assign(rootSocket.release());   // nn-network.cpp:438

When a remote peer sends nSockets = 0, nNodes wraps to 0xffffffff and the
zero-length vector has no element 0. NnSocket::assign() (nn-network.cpp:313)
dereferences the vector's null data pointer: in Debug/ASan builds the assert
this->fd == -1 reads address 0x0, and in Release (NDEBUG) builds the statement
this->fd = fd writes to address 0x0. Both terminate the worker with SIGSEGV.

A single TCP connection sending eight bytes (nSockets = 0, nodeIndex = 0) is
sufficient; no model file, credential or user interaction is required. This
was verified on current main (commit 2c00f656d988, 2026-12-10): Release -O3
exits with SIGSEGV (-11) and an ASan build aborts with SEGV on address 0x0 at
NnSocket::assign() called from NnNetwork::serve(). No upstream fix exists.

This is distinct from upstream PR #295, which added bounds and NUL checks to
the worker protocol's wire strings (readString and the weight opName). PR #295
is already present in the tested tree and does not validate nSockets,
nodeIndex or the sockets[0] index. No matching CVE/GHSA or upstream issue was
found for this handshake fault as of 2026-12-16.
```

> 判重重点：明确写出与 PR #295（已合并的 wire string 长度修复）不同——本条是 `nSockets` 计数导致的空 vector 索引，且当前 main 仍可复现。

## 3. Product type / Affected products

| 字段 | 值 |
|---|---|
| Product type | **Open-source software** |
| Vendor / project | **b4rtaz** |
| Product name | **distributed-llama** |
| Package collection URL | `https://github.com/b4rtaz/distributed-llama` |
| Package name | `distributed-llama`（不在常见包生态，可留空） |
| Homepage | `https://github.com/b4rtaz/distributed-llama` |
| Source code (CSS) | `https://github.com/b4rtaz/distributed-llama` |
| Default status | `affected` |
| Module / component | `src/nn/nn-network.cpp (NnNetwork::serve, NnSocket::assign)` |

## 4. Versions

| 字段 | 值 |
|---|---|
| Status | **affected** |
| 自由文本 | `all versions up to and including current main commit 2c00f656d988 (2026-12-10); no upstream fix as of 2026-12-16` |

> 若必须填数字范围，可填 `0` 到 `2c00f656d988`，并在 description 里写明"current main is affected"。

## 5. CVSS（选 CVSS v3.1）

| Metric | 值 |
|---|---|
| Attack Vector | **Network** |
| Attack Complexity | **Low** |
| Privileges Required | **None** |
| User Interaction | **None** |
| Scope | **Unchanged** |
| Confidentiality | **None** |
| Integrity | **None** |
| Availability | **High** |
| Vector | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` |
| Base Score | **7.5 (High)** |

CVSS v4.0 备用（若表单要求）：

```
CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N
```

## 6. CWE（Weaknesses）

| 字段 | 值 |
|---|---|
| 主 CWE | **CWE-476**（NULL Pointer Dereference） |
| 次 CWE（若可多选） | **CWE-787**（Out-of-bounds Write，Release 下写 NULL） |

也可补 CWE-20（Improper Input Validation）。主项建议 CWE-476，因为实际崩溃点是空指针解引用。

## 7. References（至少一条 public URL）

```
https://github.com/xy-su17/xinyusu-security-advisories/tree/main/35_distributed_llama_nsockets_null_write
https://github.com/b4rtaz/distributed-llama/issues/<ISSUE_NUMBER>
https://github.com/b4rtaz/distributed-llama/pull/295
https://github.com/b4rtaz/distributed-llama/blob/main/src/nn/nn-network.cpp
```

> 第一条 advisory 目录推送后即为公开引用；第 3 条已合并 PR 主动列出以说明已判重、不是同一个问题。

## 8. 其它可选字段

| 字段 | 建议 |
|---|---|
| Title | `b4rtaz/distributed-llama worker handshake with nSockets=0 causes NULL pointer dereference (remote DoS)` |
| Credits | `Xinyu.Su (Information Engineering University, Zhengzhou, China)` |
| Impacts | `Denial of Service` |
| Workarounds | `Do not expose the worker port to untrusted networks; use a firewall or VPN until a fix is available.` |
| Source | `https://github.com/b4rtaz/distributed-llama` |

## 9. 提交前自检

- [ ] Description 不含完整 PoC 脚本 / ASan 日志
- [ ] Description 保留与 PR #295 的判重区分段落
- [ ] References 至少 1 条已公开 URL（advisory 目录推送后补）
- [ ] CWE 主项 = **CWE-476**
- [ ] CVSS v3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`，7.5 High
- [ ] Vendor = b4rtaz，Product = distributed-llama
- [ ] Version 写 `current main 2c00f656d988 (no fix)`
- [ ] 点击底部 **Submit** 提交
