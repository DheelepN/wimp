# WIMP™ Future Expansion Plan

Tracks the 6 high-leverage library expansion items after **v0.3**. Priorities **1** and **4** are **DONE**; Priorities **2, 3, 5, and 6** remain planned for subsequent milestones.

## Completed (v0.3)

| Priority | Item | Status | Verified Proof |
| :---: | :--- | :---: | :--- |
| **1** | **Web & AI-Boundary Validators:** `StrictJson`, `SafeUrl` (IANA `2000::/3` IPv6 allowlist), `StrictUtf8`, `EmailAddr`, `PublicIpAddr`, `IpAddr`, `Cidr` (+ `cidr_contains`) | **DONE** | Zero-dep Rust + Python + `wimp_validate_ext_json` C ABI + Z3 `QF_BV` + `0` diff mismatches + `5M` fuzz (`0` panics) |
| **4** | **Agent / API Policy Sinks & MCP Packages:** `sink http`, `sink sql`, `sink fs` + pre-built `specs/mcp_http_guard.wimp`, `specs/mcp_sql_guard.wimp`, `specs/mcp_fs_exec_guard.wimp` | **DONE** | `18/18`+ Rust↔Python rule parity + indexed in `docs/registry/index.json` (installable via `wimp pkg add mcp_*`) |

## Planned (Future Milestones)

| Priority | Item | Current Baseline | Next Concrete Milestones |
| :---: | :--- | :--- | :--- |
| **2** | **Deeper Protocol & File Bodies** *(beyond framing/`--strict-eof`)* | `--strict-eof` DONE (`asn1`, `tls`, `http1`, `ssh`, `http2`, `bgp`, `mqtt`); header/TLV parsers live | 1. Full `ZIP` central-directory vs local-header mismatch & zip-bomb ratio checks.<br/>2. Recursive depth-capped `ASN.1 DER` + `X.509` TBS/SAN parsing.<br/>3. `ELF64` & `PE/COFF` (incl. DOS `MZ` stub) section/segment bounds validation.<br/>4. Full `DNS` RR RDATA parsing (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `SRV`).<br/>5. `DNP3` CRC-16 link-header verification. |
| **3** | **More Codegen Targets** | `rust`, `c-header`, `python` DONE | 1. `--target go` (bounds-checked zero-dep Go package).<br/>2. `--target ts` (TypeScript/JS strict `DataView` validator).<br/>3. `--target proxy-wasm` (Envoy / ingress filter).<br/>4. `--target ebpf` (verifier-friendly Linux XDP packet guard). |
| **5** | **Mainstream Package Distribution** | Live Cloudflare Worker HTTPS registry (`wimp-registry.dsgj1235.workers.dev`) + GitHub Release `v0.3.0-alpha.1` + bundled icons | 1. Bump wheel version & publish `wimp-lang` on **PyPI**.<br/>2. Publish `wimp-core` / `wimp-runtime` / `wimp-cli` on **crates.io**.<br/>3. Publish VS Code extension to **VS Code Marketplace** & **Open VSX**.<br/>4. Support external community-signed `.wsec`/`.wimp` packages in the registry. |
| **6** | **C2CPO Epoch Compiler Backend** | Hand-written prototype ([`demos/c2cpo_m2m_demo.py`](../demos/c2cpo_m2m_demo.py) + [`demos/m2m_order.wsec`](../demos/m2m_order.wsec)) verified (`100/100` RT, `380/380` cross-epoch rej, Z3 tag bijection) | 1. Add `wimp build --target c2cpo` generating per-epoch codecs automatically from *any* `.wsec` schema (Rust/Python/C).<br/>2. Add replay-window nonce cache & key-ratcheting design review.<br/>3. External cryptographic review before any production claim. |

> **Honesty notice:** Planned items are not implemented yet and are not claimed in current benchmarks or feature counts.
