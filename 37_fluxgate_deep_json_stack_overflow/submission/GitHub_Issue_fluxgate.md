Submitted: 2026-12-17 as https://github.com/Frank1E666/fluxgate/issues/1 (open, no maintainer response at time of writing)

Title: [Security] Unauthenticated deeply nested JSON crashes gateway via unbounded recursion in admin config parser

Body:

## Summary

`fluxgate_server` accepts `POST /admin/v1/config` on the same HTTP listener as
the proxy API and dispatches it before API-key authentication. The request body
is passed to a hand-written recursive-descent JSON parser that has no nesting
depth limit. A single HTTP request with a deeply nested JSON array exhausts the
worker thread stack and terminates the whole gateway process with SIGSEGV.

## Affected code

`src/gateway/gateway_server.cpp:817-837` — `OnClientMessage()` calls
`HandleAdminEndpoint()` before `HandleProxyRequest()`, where
`AuthenticateAndAdmit()` is performed:

```cpp
if (HandleAdminEndpoint(conn, req)) { ... continue; }
HandleProxyRequest(session);
```

`src/gateway/gateway_server.cpp:577-584` — `POST /admin/v1/config` calls
`config_manager_->LoadFromJsonString(req.body, &err)`.

`src/config/json_value.cpp:70-78, 249-252` — `ParseValue()` / `ParseArray()`
recurse without a depth counter:

```cpp
if (c == '[') return ParseArray(out);
...
if (!ParseValue(&elem)) return false;
```

## Reproduction

Tested on current `main`, commit `e932f9a064097fd02368dfe13b4dee0a24435558`,
Linux x86-64, GCC 13.3.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
./build/fluxgate_server --port 18081 --backends 127.0.0.1:9001 &
python3 pocs/poc_deep_json_admin_config.py
```

The PoC body is:

```python
depth = 20000
body = b"[" * depth + b"0" + b"]" * depth
# POST /admin/v1/config with Content-Type: application/json
```

Result:

* Release `-O3`: server exits with SIGSEGV (subprocess return code `-11`,
  shell status `139`), no HTTP response.
* ASan/UBSan build: `AddressSanitizer: stack-overflow` at
  `JsonParser::ParseValue()` / `JsonParser::ParseArray()`
  (`src/config/json_value.cpp:70`, `:251`, `:78`).

The same crash occurs when the server is started with
`config/fluxgate.enterprise.json`, which sets
`governance.require_api_key_auth = true`, confirming that the admin endpoint is
not protected by the API-key check.

Full advisory, PoC and logs:
`https://github.com/xy-su17/xinyusu-security-advisories/tree/main/37_fluxgate_deep_json_stack_overflow`

## Impact

Any unauthenticated host that can reach the gateway HTTP port can terminate the
gateway process with one ~40 KB request. All inference traffic through the
gateway is interrupted until the process is restarted. No credentials, model
files, user interaction or race conditions are required.

CVSS v3.1: `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` = 7.5 (High).
CWE-674 (Uncontrolled Recursion); CWE-306 (Missing Authorization) as the
exposure factor.

## Suggested fix

1. Add a maximum nesting depth to `JsonParser` (for example 64/128) and reject
   deeper input by passing a depth counter through `ParseValue`, `ParseArray`
   and `ParseObject`.
2. Consider an iterative container parser.
3. Independently, require authentication for `/admin/v1/*` or bind it to a
   loopback-only listener.

## Dedup note

No GitHub issue, GitHub Security Advisory, CVE or GHSA for this project matched
this defect as of 2026-12-17. An unrelated Rust project named `fluxgate` appears
in search results; it is not the affected codebase.
