# 21 · basit-devBE/Local-MCP — OS 命令注入（RCE）

## 基本信息

| 字段 | 值 |
|---|---|
| 受影响组件 | npm 包 `@iflow-mcp/basit-devbe-local-mcp-server` v2.0.0（npm 最新版，2026-04-16 发布） |
| 漏洞类型 | OS Command Injection（CWE-78） |
| 严重性 | Critical，CVSS 3.1 预估 9.0+（建议 9.8：AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H） |
| 影响 | 远程代码执行（RCE），复现确认以 `uid=0(root)` 执行任意命令 |
| 渠道 | Securin CNA（disclose@securin.io），2026-11-20 邮件投递，CVE 编号申请中 |
| 投递记录 | 台账序号 21（《日常记录》工作簿"漏挖"子表），发送邮件编号 46345 |

## 漏洞摘要

多个 MCP 工具处理器将用户可控的工具参数**直接字符串拼接**进 shell 命令，经 `child_process.exec()`（默认 `shell:true`）执行，无任何输入校验/白名单/转义。且 `MCP_AUTH_TOKEN` 仅在 `NODE_ENV=production` 时强制，默认 development 模式无鉴权，Streamable HTTP 传输（`POST /mcp`）可直接触达。

7 个语义上为「查询/诊断」的工具全部可注入（均已在远程服务器以标记文件法复现确认）：

| 工具名 | 注入参数 | 拼接命令 |
|---|---|---|
| whois | query | `` `whois ${query} 2>&1` `` |
| which | command | `` `which ${command} … \| where ${command} …` `` |
| ping | host | `` `ping -c ${count} ${host}` `` |
| traceroute | host | `` `traceroute ${host}` `` |
| dns_lookup | host | `` `nslookup ${host} …` `` |
| port_scan | host | `` `nc -z -w${timeoutSecs} ${host} ${port} 2>&1` `` |
| disk_usage | path（`"` 闭合绕过） | `` `du -h --max-depth=${depth} "${p}" …` `` |

## 文件清单

- `漏洞报告_命令注入.md` — 完整漏洞报告（根因 / 受影响工具 / 攻击链 / 修复建议）
- `CNA提交材料_CVE申请.md` — Securin CNA 用的 CVE 申请材料（英文结构化）
- `复现证据包_PoC.md` — 复现步骤与证据
- `Securin投递邮件_2026-11-20.txt` — 2026-11-20 投递 Securin 的邮件原文
