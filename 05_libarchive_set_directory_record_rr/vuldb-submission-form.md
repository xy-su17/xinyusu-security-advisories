# VulDB submission form — Rock Ridge SL NULL write

## 表格序号 5（NULL 写）

| 字段 | 填写内容 |
|---|---|
| 供应商 | libarchive |
| 产品 | libarchive |
| 版本 要么提交 | 3.7.5；master `79c571f8` (2026-10-21) 亦受影响。3.6.2 中该复现器未触发，但三处阈值判断与 3.7.5/master 逐字节相同，不能据此认定不受影响 |
| Vulnerability Class | 空指针写入 (CWE-476) |
| 描述 | libarchive ISO9660 writer 生成 Rock Ridge “SL”（符号链接）System Use 字段时，三处空间检查存在 1 字节不一致：进入 SL 块前要求剩余空间 ≥12，`while (*sl && sllen + 11 < slmax)` 要求 ≥12，但 CONTINUE 轮分配下一 record 时只要求 ≥11。System Use Area 恰好剩 11 字节时，CONTINUE 轮检查不分配新 record，`slmax` 保持 11，while 条件 `0 + 11 < 11` 为假导致循环体不执行，指向 CONTINUE 标志字节的 `cf` 保持 NULL；而 `*sl` 仍非空、`bp` 非 NULL，于是执行 `*cf |= 0x01`，向地址 `0x00000000` 写入，在 `archive_write_close()` 内触发 WRITE 型 SIGSEGV。干净 x86_64 构建退出码 139；ASan/UBSan 报告 `store to null pointer of type 'unsigned char'` 与 `SEGV on unknown address 0x00000000`，栈顶 `set_directory_record_rr()`。gdb 现场：`sllen=0, slmax=11, cf=0x0, cl=0x0, bp=0x...a60`。触发需要六个条目共同把 System Use Area 填充到恰好 11 字节，单一条目无法达到，属于比表单 1 更严格的攻击者前提。上游 commit `e8d1caf9` (2026-06-07) 曾尝试在同一函数修复空指针解引用，仅把循环前预留从 `<7` 提高到 `<12`，未动 CONTINUE 轮的 `<11`，且 `git tag --contains e8d1caf9` 为空，3.7.5 既无该部分修复也无下述防护。影响为拒绝服务（CWE-476），无读写原语，不损害机密性或完整性。CVSS v3.1：`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` ≈ 7.5；若认为多条目前提较难，`AC:H` 为 5.9。建议修复：将 CONTINUE 轮检查 `< 11` 改为 `< 12`，或防御性写成 `if (bp != NULL && cf != NULL) *cf |= 0x01`。补丁交叉测试证明该漏洞与表单 1 的空指针读相互独立，应分配两个独立 CVE ID。上游联系记录：2026-10-23 已发送 `security@libarchive.de` 并提交 GitHub 私有漏洞报告，截至 2026-12-10 已一个多月未获回复，故申请 CVE 并提交 VulDB。 |
| 公告 / 利用 / 概念验证 | https://github.com/xy-su17/xinyusu-security-advisories/tree/main/05_libarchive_set_directory_record_rr |
| Request a CVE | 勾选。前置条件：(1) 已事先联系供应商，2026-10-23 发送私报；(2) 尚未分配 CVE；(3) 未提交给其他 CNA。 |
