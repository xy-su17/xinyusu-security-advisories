# MITRE CVE Services 请求表单填写（b4rtaz/distributed-diffusion-llm）

说明：本条为**远程未认证 DoS**，CVSS 7.5(High)，与 `distributed-llama` 是不同仓库/产品，需独立报送。**当前状态：用户已明确暂不提交（2026-12-17）；以下仅为预填草稿，MITRE/VulDB 均未提交。** 后续如恢复报送，提交后 MITRE 预分配编号填在页面顶部。

---

## 1. 顶部 / Header

| 字段 | 填写 |
|---|---|
| State | `PUBLISHED` 或保持默认 `RESERVED` 直到公开 |
| Requestor | `xinyu.su@zut.edu.cn` |
| Organization | `Information Engineering University, Zhengzhou, China` |
| CVE | 提交后系统预分配（`CVE-2026-XXXXXXX`），不用自己填 |

## 2. Description(英文,可直接粘贴;不含 PoC 脚本与完整 ASan 日志)

```
b4rtaz/distributed-diffusion-llm is a distributed DiffusionGemma inference
engine. Its worker process listens on 0.0.0.0:9990 by default and performs an
unauthenticated TCP handshake in NnNetwork::serve() (src/nn/nn-network.cpp).
The first wire field, nSockets (uint32_t), is read from the socket and used
without a lower bound:

    readSocket(rootSocketFd, &nSockets, sizeof(nSockets));
    NnUint nNodes = nSockets - 1;
    std::vector<NnSocket> sockets(nSockets);
    sockets[0].assign(rootSocket.release());   // nn-network.cpp:313

When a remote peer sends nSockets = 0, nNodes wraps to 0xffffffff and the
zero-length vector has no element 0. NnSocket::assign() (nn-network.cpp:284)
dereferences the vector's null data pointer: in Debug/ASan builds the assert
this->fd == -1 reads address 0x0, and in Release (NDEBUG) builds the statement
this->fd = fd writes to address 0x0. Both terminate the worker with SIGSEGV.

A single TCP connection sending eight bytes (nSockets = 0, nodeIndex = 0) is
sufficient; no model file, credential or user interaction is required. This
was verified on main (commit 208a14463dfe7ac9b049269170445d48d67c3884,
2026-11-01): Release -O3 exits with SIGSEGV (139) and an ASan build aborts
with SEGV on address 0x0 at NnSocket::assign() called from
NnNetwork::serve() from runDiffusionGemmaWorker(). No upstream fix exists.

No matching CVE/GHSA or upstream issue for this handshake fault was found as
of 2026-12-16. Note: the same author's separate project distributed-llama has
an analogous handshake issue; this request concerns a distinct codebase
(distributed-diffusion-llm, its own src/nn/nn-network.cpp and
src/diffusion-gemma-app.cpp, entry point runDiffusionGemmaWorker()) and
requires its own fix and identifier.
```

> 判重重点:明确写出这是**独立仓库/产品**(distributed-diffusion-llm),入口 `runDiffusionGemmaWorker()`、行号 `:313`/`:285` 与 distributed-llama 的 `:438`/`:314` 不同,需要独立修复与独立 CVE。

## 3. Product type / Affected products

| 字段 | 值 |
|---|---|
| Product type | **Open-source software** |
| Vendor / project | **b4rtaz** |
| Product name | **distributed-diffusion-llm** |
| Package collection URL | `https://github.com/b4rtaz/distributed-diffusion-llm` |
| Package name | `distributed-diffusion-llm`(不在常见包生态,可留空) |
| Homepage | `https://github.com/b4rtaz/distributed-diffusion-llm` |
| Source code (CSS) | `https://github.com/b4rtaz/distributed-diffusion-llm` |
| Default status | `affected` |
| Module / component | `src/nn/nn-network.cpp (NnNetwork::serve, NnSocket::assign)` |

## 4. Versions

| 字段 | 值 |
|---|---|
| Status | **affected** |
| 自由文本 | `all versions up to and including current main commit 208a14463dfe7ac9b049269170445d48d67c3884 (2026-11-01); no upstream fix as of 2026-12-16` |

> 若必须填数字范围,可填 `0` 到 `208a144`,并在 description 里写明 "current main is affected"。

## 5. CVSS(选 CVSS v3.1)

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

CVSS v4.0 备用(若表单要求):

```
CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N
```

## 6. CWE(Weaknesses)

| 字段 | 值 |
|---|---|
| 主 CWE | **CWE-476**(NULL Pointer Dereference) |
| 次 CWE(若可多选) | **CWE-787**(Out-of-bounds Write,Release 下写 NULL) |

也可补 CWE-20(Improper Input Validation)。主项建议 CWE-476,因为实际崩溃点是空指针解引用。

## 7. References(至少一条 public URL)

```
https://github.com/xy-su17/xinyusu-security-advisories/tree/main/36_distributed_diffusion_llm_nsockets_null
https://github.com/b4rtaz/distributed-diffusion-llm/issues/<ISSUE_NUMBER>
https://github.com/b4rtaz/distributed-diffusion-llm/blob/main/src/nn/nn-network.cpp
https://github.com/b4rtaz/distributed-diffusion-llm
```

> 第一条 advisory 目录推送后即为公开引用;提交 issue 后把第 2 条的 `<ISSUE_NUMBER>` 替换为实际编号。

## 8. 其它可选字段

| 字段 | 建议 |
|---|---|
| Title | `b4rtaz/distributed-diffusion-llm worker handshake with nSockets=0 causes NULL pointer dereference (remote DoS)` |
| Credits | `Xinyu.Su (Information Engineering University, Zhengzhou, China)` |
| Impacts | `Denial of Service` |
| Workarounds | `Do not expose the worker port to untrusted networks; use a firewall or VPN until a fix is available.` |
| Source | `https://github.com/b4rtaz/distributed-diffusion-llm` |

## 9. 提交前自检

- [ ] Description 不含完整 PoC 脚本 / ASan 日志
- [ ] Description 保留与 distributed-llama 是独立代码库的判重区分段落
- [ ] References 至少 1 条已公开 URL(advisory 目录推送后补)
- [ ] CWE 主项 = **CWE-476**
- [ ] CVSS v3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`,7.5 High
- [ ] Vendor = b4rtaz,Product = **distributed-diffusion-llm**
- [ ] Version 写 `current main 208a144 (no fix)`
- [ ] 点击底部 **Submit** 提交
