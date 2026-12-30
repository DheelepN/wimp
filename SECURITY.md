# Security Policy

> **Status:** **WIMP™ (Wire Integrity & Memory-safe Programming)** — renamed from provisional `seclang` to avoid ModSecurity `SecLang` — ships **`wimp-rs v0.3.0-alpha.1`** (zero-dependency native Rust AST/IR/typechecker/IR-codegen compiler + runtime) alongside Python reference **`v0.1.0a1`**. **No independent external third-party security audit has been performed yet.**

See also: [LEVEL5_ROADMAP.md](https://github.com/DheelepN/wimp/blob/main/LEVEL5_ROADMAP.md) · [GOVERNANCE.md](https://github.com/DheelepN/wimp/blob/main/GOVERNANCE.md) · [TRADEMARK.md](https://github.com/DheelepN/wimp/blob/main/TRADEMARK.md) · [Honest Non-Goals](https://dheelepn.github.io/wimp/non-goals.html) · [LICENSE-MIT](https://github.com/DheelepN/wimp/blob/main/LICENSE-MIT) · [LICENSE-APACHE](https://github.com/DheelepN/wimp/blob/main/LICENSE-APACHE).

## Current Guarantees vs Non-Goals

**Enforced today (`wimp-rs v0.3.0-alpha.1` + Python reference `v0.1.0a1`):**
- Default-`untrusted` (`?T`) input tracking with sink-specific taint lattice (`exec`, `fs`, `http`, `sql`, `log`, `csv`, `wire` bounds).
- Compile-time blocking of implicit `secret` (`!T`) output, formatting, comparison, branching, indexing, div/mod, variable shifts, and panic interpolation.
- Pure, declarative, no-IO `wire` spec compilation via zero-dependency Rust `ast.rs -> parser.rs -> ir.rs -> typecheck.rs -> codegen.rs` pipeline with AST depth/node/budget limits (**30/30** `.wsec`/`.wimp` specs + **20/20** rule codes diff-checked in both Rust and Python, **7** extended validators incl. `StrictJson`, `SafeUrl` IANA `2000::/3`, `IpAddr`, `Cidr`, `StrictUtf8`, `EmailAddr`, `PublicIpAddr`).
- Mandatory message-wide expansion budgets, staged label-boundary validation, header-offset guards, canonical mode selection, and `reject_trailing = true` defaults in DNS/binary parsing.
- Explicit `NeedMore(Option<usize>)` TCP streaming parsers for HTTP/1.1 (`RFC 9112 §3.2/§6.3`) and TLS `ClientHello` (`RFC 8446`) in `wimp-rs` (validated on every 1-byte split).
- Linear-time Thompson NFA regex engine (`O(|pat| * |text|)`, no backtracking ReDoS).
- `catch_unwind` panic-safe FFI wrappers, paired `wimp_free_buf` destructors, and immutable-buffer (`bytes`-only, `bytearray`-rejected) Python `ctypes` bridge.

**NOT guaranteed yet:**
- Memory erasure / zeroization from RAM, registers, swap, or crash dumps.
- Constant-time execution or hardware/microarchitectural side-channel protection.
- Guarantees inside `unsafe` blocks, foreign C libraries, external binaries, or host caller code.
- 24/7 continuous Google OSS-Fuzz acceptance or external third-party security audit sign-off.

## Reporting a Vulnerability

Please do **not** open public issues for security vulnerabilities.

1. Submit a private report via [GitHub Private Vulnerability Reporting](https://github.com/DheelepN/wimp/security/advisories/new) (or review existing advisories at [github.com/DheelepN/wimp/security/advisories](https://github.com/DheelepN/wimp/security/advisories)).
2. Encrypt sensitive disclosures with the project OpenPGP public key: [docs/security-pgp.asc](https://dheelepn.github.io/wimp/security-pgp.asc) (`Ed25519` / `Curve25519`, expires `2028-12-28`, fingerprint: `7A39 C824 9D17 9879 7F74  2192 13B4 1341 2633 6716`).
3. Target triage SLAs (best-effort until multi-maintainer staffing is live): acknowledgement within `72 hours`, severity assessment within `7 days`, coordinated patch/advisory disclosure within `30–90 days` depending on severity.

## Supported Versions

| Track | Status |
| :--- | :--- |
| `wimp-rs v0.3.x-alpha` | Active alpha (security fixes on `main`) |
| Python `wimp v0.1.0a1` | Reference oracle (security fixes on `main`) |
