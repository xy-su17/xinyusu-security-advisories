# VulDB submission form — directory record NULL read

## 表格序号 4（NULL 读）

| 字段 | 填写内容 |
|---|---|
| 供应商 | libarchive |
| 产品 | libarchive |
| 版本 要么提交 | 3.4.3 – 3.7.5；master `79c571f8` (2026-10-21) 亦受影响。动态验证：3.6.2、3.7.5、master；x86_64 与 i386 均复现 |
| Vulnerability Class | 空指针解引用 (CWE-476) |
| 描述 | libarchive ISO9660 writer 在把超过 ISO9660 8 层限制的目录重定位到 `rr_moved` 时，`isoent_rr_move_dir()` 将原节点置为 `curent->dir = 0`，但仍把它留在父节点的 `subdirs` 链表中。当使用非默认选项 `iso-level=4` 时，`write_directory_descriptors()` 的遍历仍会进入该节点；`set_directory_record()` 因 `->dir == 0` 将其当作普通文件，读取从未分配的 `file->cur_content->next`（NULL + 0x18），在 `archive_write_close()` 内触发 READ 型 SIGSEGV。复现仅需要一个 9 层合法目录路径和 `iso-level=4`，不需要任何畸形数据。缺陷代码自 2011 年 commit `9d72ea76` 引入 ISO writer 起未变化，已随约 15 年版本发布。无 ASan 的干净 x86_64 构建退出码 139；ASan/UBSan 显示 `SEGV on unknown address 0x00000018`，栈顶 `set_directory_record()`。影响为拒绝服务（CWE-476），无读写原语，不损害机密性或完整性。CVSS v3.1：`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` = 7.5；若按本地归档器评估 `AV:L` 为 6.2。建议修复：在 `write_directory_descriptors()` 遍历中对 `!np->dir` 直接 `continue`；仅修补 `:3477` 不够，同一空指针在 `:3490` 和 `:3496` 被再次解引用。上游联系记录：2026-10-23 已发送 `security@libarchive.de` 并提交 GitHub 私有漏洞报告，截至 2026-12-10 已一个多月未获回复，故申请 CVE 并提交 VulDB。该漏洞与表单 2（`set_directory_record_rr()` 空指针写）经补丁交叉测试证明相互独立，应分配两个独立 CVE ID。 |
| 公告 / 利用 / 概念验证 | https://github.com/xy-su17/xinyusu-security-advisories/tree/main/04_libarchive_set_directory_record |
| Request a CVE | 勾选。前置条件：(1) 已事先联系供应商，2026-10-23 发送私报；(2) 尚未分配 CVE；(3) 未提交给其他 CNA。 |

---
