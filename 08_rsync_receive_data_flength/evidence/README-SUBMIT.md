# 提交就绪包 · 使用说明（中文内部版，不随邮件发出）

生成时间：2026-11-11 · 由 `poc/build_submission_copies.py` 从 `research/` 原件生成。
**`research/` 下的四份原始 advisory、英文提交包、中文译本、章节地图全部未改动**，本目录是可直接发送的副本。

已按 `advisory-submission-map.md` 的 6 处硬阻塞项逐条处理。

---

## 1. 目录内容

| 文件 | 用途 |
|---|---|
| `01-cover-letter-rsync.txt` | **第 ① 封邮件正文**（发 rsync 厂商），纯文本，可直接复制 |
| `02-cover-letter-exim.txt` | **第 ② 封邮件正文**（发 Exim 厂商，E-07+E-05+E-06 三合一） |
| `R-01-advisory.md` | 第 ① 封的**附件** |
| `E-07-advisory.md`、`E-05-advisory.md`、`E-06-advisory.md` | 第 ② 封的**三份附件** |
| `03-CVE-request-fields.md` | 四张 CVE 请求字段表，**仅在上游确认后**递给 CNA / 代申方；不随首封邮件发。**注意：其中 R-01 那张已因 2026-11-12 rsync 上游判定 non-security 而作废，见 §3.2** |
| `04-reply-rsync-non-security.txt` | 2026-11-12 对 rsync 上游判定的回信草稿：接受定性、不申请 CVE、改提普通 hardening 补丁；**待确认后发送** |

`exim-findings-advisory.md`（E-01~E-04）**故意不放在本目录**：它是 non-security patch-quality 报告，不进安全邮件。

---

## 2. 怎么发

| 邮件 | To | 正文 | 附件 |
|---|---|---|---|
| ① rsync | rsync-security / GitHub PVR | `01-cover-letter-rsync.txt` | `R-01-advisory.md` |
| ② Exim | security@exim.org（**一封**，不要拆成三封） | `02-cover-letter-exim.txt` | `E-07` + `E-05` + `E-06` 三份 |

顺序：先私下披露 → 由上游 / CNA 决定是否发 CVE → 补丁发布后再公开。
**不要自行申请或公布 CVE 编号，不要提前公开 PoC。**

`03-CVE-request-fields.md` 里的 4 张表是后续递给 CNA 的最小字段集；每张表已加 `Discoverer` 行，`Reproducer` 统一为 "Available on request"。

---

## 3. 作者与联系方式（已补齐）

```
Xinyu.Su — Information Engineering University, Zhengzhou, China
xinyu.su@zut.edu.cn
```

出现位置：四份 advisory 的 `**Researcher:**`、两封封面信的 `Researcher:` / `Contact:`、`03-CVE-request-fields.md` 的抬头与 4 张 `Discoverer` 行。所有占位符已清除。

### 3.1 状态更新（2026-11-11）

**两封私下披露邮件（rsync / Exim）已由用户发出。** 本目录因此从「待发稿」转为**归档副本**：

* **不要再重复发送**；不要在公开 issue / 邮件列表贴 PoC 或原始 fuzz 日志。
* 四份 advisory 的技术内容与已发送版本保持一致——本轮只补齐联系邮箱，**未改动任何结论、数值或章节**。
* 后续是等待上游回应：Exim 侧两个技术提问（二次展开可达性、是否内置 `${rfc2047d:}` 类表达式）与 rsync 侧引入版本 / 认证前提，答案决定 CVSS 与是否分配编号。
* 若上游确认值得编号，再用 `03-CVE-request-fields.md` 走 CNA 或由上游代申，**不要自行申请或公布 ID**。Exim 本身不是 CNA，其历史编号多由 MITRE 分配，4.100.1 那批还同时使用了 GCVE（GNA 25）。
* 协调披露日期以对方流程为准。Exim 官方 *Security Release Process* 倾向快速发布、提前 1–2 天通知 `distros@vs.openwall.org`、避免周五发布；材料里「默认 90 天」只是通用提案，不构成对上游的约束。

### 3.2 rsync 上游回复与处置（2026-11-12）

**上游原话**（Omar Elsayed / seks99x）：

> "Thanks for your report. We do not accept any DoS that does not affect public read-only daemons or memory dependent as a security issue."

**判定：R-01 被归为 non-security，不发 CVE、不发安全公告。** 这不是敷衍，而是与**我们自己报告里已写明的技术事实**精确对应：

* `R-01-advisory.md` §4 攻击者模型：daemon 成为受害者需要 `read only = no` 的**可写模块**；公共只读 daemon 在下载场景中是 sender，不走 `receive_data()`。
* §9 `Known workarounds` 第一条就是 `read only = yes`（无写模块）。
* §6.3：**0 ASan / 0 UBSan 错误**，原文明确写「must not be described as memory corruption」。
* 即：纯 CPU / 资源耗尽 + 只影响非典型部署 = 同时不满足上游的两个门槛。

**公开口径核对**（`rsync.samba.org/security.html`，2026-11-12）：rsync **并非一概拒绝 DoS**，划线在「是否打到公共只读 daemon / 是否涉及内存破坏」：

| 条目 | 内容 | 与 R-01 的关系 |
|---|---|---|
| `CVE-2026-119741 (HIGH)` | 恶意 receiver 让 **sender** 逐字节算强校验和，「Repeating this across public daemon connections can exhaust host CPU」 | 影响公共 daemon 的 CPU DoS 被接受；**方向与 R-01 相反** |
| `CVE-2026-53794 (MEDIUM)` | 远端 peer 用 `--max-alloc=0` 关掉 sanity cap | 已覆盖 R-01 中「`--max-alloc=0` 使循环无界 / RSS 2.01 GiB」那一半 |
| `CVE-2026-70453 / 70455 / 70464 (HIGH)` | hash_search 二次 CPU 耗尽、Zstd worker 耗尽、握手 DoS 锁死 daemon 模块 | 均为影响 daemon 的资源耗尽，获发 CVE |
| 3.4.2 三个缺陷 | 未发 CVE，理由是「只影响攻击者自身连接、等价于自行关闭 socket」 | 与 R-01 的排除逻辑同类 |

**处置（已定，等执行确认）**：

1. **接受判定，撤回 CVE 申请意图**；不自行向 MITRE / CNA 申请（厂商已明确否认安全定性，自行申请只会产生 disputed 条目）。
2. 不公开 PoC、不开公开 issue、不把「7.5 HIGH」当既成结论对外使用。
3. R-01 降级为「已私下披露 / 厂商判定 non-security / 补丁待以普通 hardening 提案」。四份 advisory 正文与技术证据**保持与已发送版本一致，不回改**。
4. 备好回信 `04-reply-rsync-non-security.txt`：接受判定 + 说明依据 + 询问是否欢迎以普通 issue / PR 提交那 5 行对称性钳制补丁（`match.c` 已有、`receiver.c` 缺）。**尚未发送，等用户确认。**

**对其它两批无影响**：Exim 仍待回复；Squid SQ-01 已于 2026-11-12 发送（`research/submission-squid/` 转为归档）。注意 Squid 项目口径不同（2026 年 GHSA 中 DoS 有 Critical / High），SQ-01 打的是代理主进程、影响全部用户，比 R-01 强；但它同样是 DoS，仍需预期被降级为 hardening 的可能。

---

## 4. 6 处硬阻塞项 · 落实状态

| # | 项目 | 状态 |
|---|---|---|
| 1 | **E-07 标题与 §7 Title 的 UAF / `dangling` 措辞** | ✅ 标题改为 `... leaves numeric expansion state behind across message boundaries`；§7 Title 同步；§2.3 标题改为 `Store lifetime at message boundaries`；§3.4/§3.5 去掉轮次编号；字段表 Title 同步 |
| 2 | `Researcher` 占位与联系邮箱 | ✅ 已全部填齐（见 §3）；无残留占位符 |
| 3 | `Status: (draft, 2026-11-09)` | ✅ 改为 `submission copy (2026-11-11)`；`Suggested channel` / `Disclosure channel` 已删 |
| 4 | 三份重复的 `Disclosure plan` | ✅ 见下方「与清单的两处偏差」 |
| 5 | `Round N` 与本地路径 | ✅ 7 份文件全部校验为 0 残留；`Scripts:` 段统一为 "available on request" |
| 6 | 去重与技术提问 | ✅ 去重表删掉 `Local findings register` / `fetched 2026-11-09` / `not fetched in this round`；两个决定严重度的问题保留在 `02-cover-letter-exim.txt` 第 34–43 行（原样） |

### 与章节地图的两处偏差（有意为之，请知悉）

* **`Disclosure plan` 没有整节删除，而是改写成一段 3 行的 `Coordinated disclosure` 让权声明**（R-01 为 §10，其余为 §8）。原因：整节删除会造成章节跳号并破坏交叉引用；而厂商确实需要知道披露意向。现在每份只有一句「未公开 PoC、未自行编号、建议 90 天协调期、请确认日期、CVE 决策交维护者」，不再是三份重复的四步命令式清单。
* **`poc/` 目录前缀被去掉，脚本文件名保留**（如 `` `poc/verify_exim_e07_daemon.sh` `` → `` `verify_exim_e07_daemon.sh` ``）。原因：脚本名对厂商复现有用，真正敏感的是工作区目录结构与 `/root/` `/tmp/` 绝对路径——后者已全部替换为 `local evidence log` / `a local test configuration`。各份 §Scope 末尾统一注明 "Reproducer scripts … available on request"。

### 其余改写

* E-05/E-06/E-07 的 `§7 Suggested CVE metadata` → `§7 Impact assessment (for maintainer review)`；**R-01 §9 原名保留**（唯一明确申请 CVE 的一例）。
* 各份 `§Scope` 由 10 条左右的研究日志压缩为 4 条：授权边界 / **「未证明什么」** / 「不是什么」 / 复现脚本可应要求提供。E-07 的阴性结论（0 ASan UAF、0 Valgrind Invalid reads、33/33 释放栈来自 harness）完整保留。
* E-07 顶部 28 行的 Honest scope 压缩为 14 行，过程数字移回证据章节。
* 两封封面信去掉了 `(round 7)` / `(round 8)` 引用与 Markdown 加粗 / 引用符，输出为纯文本邮件正文。

---

## 5. 一致性校验结果

```
R-01  CVSS MATCH (2/2)  CWE MATCH
E-05  CVSS MATCH (2/2)  CWE MATCH
E-06  CVSS MATCH (2/2)  CWE MATCH
E-07  CVSS MATCH (2/2)  CWE MATCH
字段表  CWE 11/11 一致 · Discoverer 行 4/4
残留标记（Round N / `poc/` / 绝对路径 / draft / 占位符 / dangling）：7 份文件全部 CLEAN
```

技术证据（根因代码、实测数值、RC、CPU/RSS、ASan/Valgrind 结果、补丁 diff 与 A/B 对照）**一条未删**；四份从 1,666 行降到 1,559 行，减少的全部是内部叙事。

---

## 6. 绝对不要发出去的东西

* `research/vuln-research-report-round2…8.html`（7 份）、`vuln-research-report.md/html`；
* `research/CVE-submission-bundle-ZH.html`、`CVE-submission-bundle-ZH.md`（中文自看本）；
* `research/CVE-submission-bundle-EN.md` 的 §0 路由表、§11 附件索引、§12 检查清单（内部管理内容）；
* `research/advisory-submission-map.html/.md`（本目录的上层编辑地图，内部用）；
* `research/poc/` 原始脚本、原始 fuzz 日志、artifact 清单 —— 统一写 "available on request"；
* 内部编号 `E-0x`、任务号、本地绝对路径、研究主机标识、任何凭据。

**分级不要抹平**：只有 R-01 写「Ready for CVE request」；E-05 / E-06 / E-07 写「私下披露，CVE 由维护者决定」。四者都不是 RCE、堆溢出、越界写或内存破坏。

---

## 7. 研究环境收尾（未动，等你决定）

授权服务器上 `wb-vuln-fuzz.service` 仍在运行（24h 长期 fuzz unit），`exim-fuzz/artifacts` 已累积 542 个；`core_pattern` 当前是 Ubuntu apport 默认值，未被改回 `core`。临时 SSH 公钥授权仍在。

这些都不影响提交材料，且停止 fuzz / 删除公钥会切断后续挖掘能力，**本轮没有擅自改动**。如果确认研究结束，可以再让我做清理（停 unit、按公钥前缀删除授权行、归档证据）。

---

*本文件是内部索引，不随任何披露邮件发出。*
