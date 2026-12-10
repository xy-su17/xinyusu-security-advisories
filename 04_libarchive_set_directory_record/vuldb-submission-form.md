# VulDB submission form — directory record NULL read

## 表格序号 4（NULL 读）

| 字段 | 填写内容 |
|---|---|
| 供应商 | libarchive |
| 产品 | libarchive |
| 版本 要么提交 | 3.4.3 - 3.7.5; current master 79c571f8 (2026-10-21) is also affected. Dynamically verified on 3.6.2, 3.7.5 and master, on both x86_64 and i386. |
| Vulnerability Class | NULL pointer dereference (CWE-476) |
| 描述 | libarchive's ISO9660 writer relocates directories that exceed the ISO9660 eight-level nesting limit into rr_moved via isoent_rr_move_dir(), which demotes the original node with curent->dir = 0 but leaves it linked in its parent's subdirs list. When the non-default option iso-level=4 is used, write_directory_descriptors() still descends into that demoted node. set_directory_record() then treats it as a regular file because ->dir == 0 and dereferences file->cur_content->next, which was never allocated for a relocated directory. This reads from NULL + 0x18 and causes a SIGSEGV inside archive_write_close(). Only a legitimate nine-component directory path and iso-level=4 are required; no malformed input is involved. The defective sequence was introduced by commit 9d72ea76 in 2011 and is unchanged through 3.4.3-3.7.5 and current master 79c571f8 (2026-10-21); it has shipped for about 15 years. Dynamically verified on 3.6.2, 3.7.5 and master on both x86_64 and i386. A clean x86_64 build without sanitizers exits with 139; ASan/UBSan report SEGV on unknown address 0x00000018 with set_directory_record() at the top of the stack. Impact is denial of service (CWE-476): a fixed-address NULL read with no read/write primitive and no confidentiality or integrity impact. CVSS v3.1: AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H = 7.5; AV:L gives 6.2 if the product is treated as a local archiver. Suggested fix: skip demoted nodes in write_directory_descriptors() with if (!np->dir) continue; patching line 3477 alone is insufficient because the same NULL pointer is dereferenced again at lines 3490 and 3496. Disclosure timeline: the issue was reported by email to security@libarchive.de on 2026-10-23 and also filed as a GitHub Private Vulnerability Report. No response has been received to date; as of 2026-12-10 this is 48 days, more than one month, with no CVE assigned and no submission to another CNA. This bug is independent from the NULL write in set_directory_record_rr() (separate report), confirmed by patch cross-testing, and should receive its own CVE ID. |
| 公告 / 利用 / 概念验证 | https://github.com/xy-su17/xinyusu-security-advisories/tree/main/04_libarchive_set_directory_record |
| Request a CVE | 勾选。前置条件：(1) 已事先联系供应商，2026-10-23 发送邮件并私报；(2) 尚未分配 CVE；(3) 未提交给其他 CNA。 |

---
