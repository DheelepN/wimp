# Vendored Single-File WIMP™ Guards (No Dependency Required)

Copy a single file straight into your small Python, C/C++, or Rust project — **zero external dependencies**, dual-licensed **`MIT OR Apache-2.0`**, no lock-in.

| File | Language | What It Protects |
| :--- | :--- | :--- |
| [`wimp_mcp_guards.py`](wimp_mcp_guards.py) | Python 3.11+ (stdlib only) | `StrictJson`, `SafeUrl` (strict IANA `2000::/3` IPv6 allowlist + `resolve_and_check_public_url`), `PublicIpAddr`, `Cidr`, `Hostname` (blocks `-f`/`@`/`+`), `StrictUtf8`, `EmailAddr` |
| [`wimp_dns_guard.h`](wimp_dns_guard.h) | C11 / C++17 (`-Wall -Wextra -Werror`) | Panic-safe C ABI header paired with generated Rust `cdylib` (`wimp_dns_validate_query` + `wimp_free_buf`) |
| [`wimp_dns_guard.rs`](wimp_dns_guard.rs) | Rust (0 crates) | Standalone `Secret<T>`, `Hostname`, budgeted RFC 1035 DNS validator, panic-safe `extern "C"` ABI |

## Quick Copy-Paste (Python MCP / CLI Tool)

```python
from wimp_mcp_guards import SecError, parse_strict_json, resolve_and_check_public_url, validate_hostname

host = validate_hostname(user_host)          # blocks -f/etc/passwd, @, +, _, trailing dot
ips = resolve_and_check_public_url(user_url) # call inside redirect hooks too!
payload = parse_strict_json(raw_bytes)       # blocks dup keys, NaN/Inf, BOM, lone surrogates
```

> **Honesty notice:** Alpha, unaudited (`MIT OR Apache-2.0`). Validating `getaddrinfo()` before connecting reduces SSRF risk, but does not alone eliminate DNS-rebinding TOCTOU; re-check every redirect hop and pin the resolved IP when your HTTP client supports it.

Please keep the 2-line `SPDX-License-Identifier` + `Source: https://github.com/DheelepN/wimp` header, and feel free to open a PR adding your project to [`ADOPTERS.md`](../ADOPTERS.md).
