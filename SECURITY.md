# Security Policy

> **Status:** **WIMP (Wire Integrity & Memory-safe Programming)** — formerly prototyped internally as `seclang` — ships **`seclang-rs v0.2.0-alpha.1`** (native Rust runtime + syntax-directed core checker) alongside Python prototype **`v0.1.0a1`**. **No independent external third-party security audit has been performed yet.**

## Current Guarantees vs Non-Goals

**Enforced today (`seclang-rs v0.2.0-alpha.1` + Python `v0.1.0a1`):**
- Default-`untrusted` input tracking with sink-specific taint lattice (`exec`, `fs`, `log`, `csv`, `packet` bounds).
- Compile-time blocking of implicit `secret` output, formatting, comparison, branching, indexing, div/mod, variable shifts, and panic interpolation.
- Pure, declarative, no-IO `packet` spec compilation with AST depth/node/budget limits (`25/25` `.sec` specs checked in both Rust and Python).
- Mandatory message-wide expansion budgets, staged label-boundary validation, header-offset guards, canonical mode selection, and `reject_trailing = true` defaults in DNS/binary parsing.
- Explicit `NeedMore(Option<usize>)` TCP streaming parsers for HTTP/1.1 (`RFC 9112 §3.2/§6.3`) and TLS `ClientHello` (`RFC 8446`) in `seclang-rs` (validated on every 1-byte split).
- Linear-time Thompson NFA regex engine (`O(|pat| * |text|)`, no backtracking ReDoS).
- `catch_unwind` panic-safe FFI wrappers, paired `seclang_free_buf` destructors, and immutable-buffer (`bytes`-only, `bytearray`-rejected) Python `ctypes` bridge.

**NOT guaranteed yet:**
- Memory erasure / zeroization from RAM, registers, swap, or crash dumps.
- Constant-time execution or hardware/microarchitectural side-channel protection.
- Guarantees inside `unsafe` blocks, foreign C libraries, external binaries, or host caller code.
- Full AST/typecheck/codegen parity between `seclang-rs` and Python `v0.1.0a1` (still in progress).
- 24/7 continuous OSS-Fuzz coverage or external third-party audit sign-off.

## Reporting a Vulnerability

Please do **not** open public issues for security vulnerabilities.
Before public release:
1. Enable **GitHub Private Vulnerability Reporting** on the repository.
2. Publish a PGP-backed `security@<final-domain>` contact.
3. Target triage SLAs (best-effort until multi-maintainer staffing is live): acknowledgement within `72 hours`, severity assessment within `7 days`, coordinated patch/advisory disclosure within `30–90 days` depending on severity.

## Supported Versions

| Track | Status |
| :--- | :--- |
| `seclang-rs v0.2.x-alpha` | Active alpha (security fixes on `main`) |
| Python `seclang v0.1.0a1` | Reference prototype (security fixes on `main`) |
