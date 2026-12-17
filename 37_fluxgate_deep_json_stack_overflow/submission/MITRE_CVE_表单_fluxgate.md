# MITRE CVE Services 请求表单填写（Frank1E666/fluxgate）

说明：本条是**远程未认证 DoS**，CVSS 7.5（High）。上游 issue #1 已于 2026-12-17 提交并公开；当前材料已归档并同步 GitHub advisory 仓库与漏挖表，但**尚未提交** MITRE / VulDB。

---

## 1. 顶部 / Header

| 字段 | 填写 |
|---|---|
| State | `PUBLISHED` 或保持默认 `RESERVED` 直到公开 |
| Requestor | `xinyu.su@zut.edu.cn` |
| Organization | `Information Engineering University, Zhengzhou, China` |
| CVE | 提交后系统预分配（`CVE-2026-XXXXXXX`），不用自己填 |

## 2. Description（英文，可直接粘贴）

```
Frank1E666/fluxgate is a C++17 streaming LLM inference gateway. The default
fluxgate_server binary binds 0.0.0.0:8080. Its hand-written HTTP server handles
POST /admin/v1/config on the same listener as the proxy API and dispatches it
in GatewayServer::OnClientMessage() (src/gateway/gateway_server.cpp:817-837)
before the proxy API-key authentication in HandleProxyRequest(). The request
body is passed directly to config_manager_->LoadFromJsonString() and parsed by
a recursive-descent JSON parser in src/config/json_value.cpp.

JsonParser::ParseValue() and JsonParser::ParseArray() (json_value.cpp:70-78 and
:249-252) recurse once per nested array or object with no nesting-depth limit.
The HTTP request parser accepts bodies up to 16 MiB
(src/http/http_parser.cpp:136-147), so an unauthenticated client can supply far
more nesting than the default thread stack can hold. A 40,001-byte body with
20,000 nested arrays ('[' * 20000 + '0' + ']' * 20000) sent as a single POST
/admin/v1/config request exhausts the stack and terminates the entire gateway
process with SIGSEGV.

Verified on current main (commit e932f9a064097fd02368dfe13b4dee0a24435558,
2026-12-07) with GCC 13.3 on Linux x86-64: the Release -O3 server exits with
SIGSEGV (subprocess return code -11) and sends no HTTP response; a preceding
GET /healthz returns 200 OK. An ASan+UBSan build reports
'AddressSanitizer: stack-overflow' at JsonParser::ParseValue()
(json_value.cpp:70) and JsonParser::ParseArray() (json_value.cpp:251) with a
5,000-level body. The crash still occurs when the shipped
config/fluxgate.enterprise.json sets governance.require_api_key_auth = true,
because the admin route is handled before authentication.

No GitHub issue, GitHub Security Advisory, CVE or GHSA matching this defect was
found as of 2026-12-17.
```

## 3. Product type / Affected products

| 字段 | 值 |
|---|---|
| Product type | **Open-source software** |
| Vendor / project | **Frank1E666** |
| Product name | **fluxgate** |
| Package collection URL | `https://github.com/Frank1E666/fluxgate` |
| Package name | `fluxgate`（不在常见包生态，可留空） |
| Homepage | `https://github.com/Frank1E666/fluxgate` |
| Source code (CSS) | `https://github.com/Frank1E666/fluxgate` |
| Default status | `affected` |
| Module / component | `src/config/json_value.cpp (JsonParser::ParseValue / ParseArray)`, `src/gateway/gateway_server.cpp (HandleAdminEndpoint)` |

## 4. Versions

| 字段 | 值 |
|---|---|
| Status | **affected** |
| 自由文本 | `all versions up to and including current main commit e932f9a064097fd02368dfe13b4dee0a24435558 (2026-12-07); no upstream fix as of 2026-12-17` |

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
| 主 CWE | **CWE-674**（Uncontrolled Recursion） |
| 次 CWE（若可多选） | **CWE-306**（Missing Authorization for Critical Function） |

也可补 CWE-20（Improper Input Validation）。主项建议 CWE-674，因为直接崩溃原因是递归失控。

## 7. References（至少一条 public URL）

```
https://github.com/xy-su17/xinyusu-security-advisories/tree/main/37_fluxgate_deep_json_stack_overflow
https://github.com/Frank1E666/fluxgate/issues/1
https://github.com/Frank1E666/fluxgate/blob/main/src/config/json_value.cpp
https://github.com/Frank1E666/fluxgate/blob/main/src/gateway/gateway_server.cpp
```

> 第一条与第二条均为已公开的引用；MITRE / VulDB 尚未提交，拿到 CVE 编号后回填。

## 8. 其它可选字段

| 字段 | 建议 |
|---|---|
| Title | `Frank1E666/fluxgate unauthenticated deep JSON request causes stack exhaustion in admin config parser (remote DoS)` |
| Credits | `Xinyu.Su (Information Engineering University, Zhengzhou, China)` |
| Exploit status | `PoC available; no public exploit observed as of 2026-12-17` |
| Suggested fix | `Add a maximum JSON nesting depth and require authentication/loopback binding for /admin/v1/*` |
