# ADR-0001: Gate 0 Design, Memory Model, Streaming, and Backend Decisions

**Status:** Accepted (29 December 2026, provisional working name `wimp`)  
**Context:** Closes Gate 0 / Milestone M0 in `LEVEL5_ROADMAP.md`.

## 1. Decisions

1. **Memory model for zero-copy views:**
   - Default to **lazy cursor views** (`DnsNameView` stores `(buf_handle, start_off)` and yields label slices during iteration — `O(1)` view size).
   - Initial label-boundary validation uses a **per-message bitset** of `len(msg)` bits (zero per-label heap growth).
   - Contiguous fields return borrowed `&'a [u8]` slices tied to the single caller input buffer; non-contiguous normalized strings require explicit `copy()` / `Owned*`.
2. **Canonical modes (mandatory on `packet` declarations):**
   - `strict`: rejects non-canonical wire forms (e.g., DNS compression pointers); guarantees `parse(build(x)) == x` and `build(parse(b)) == b`.
   - `canonical_build`: accepts valid RFC forms (e.g., DNS compression), builds canonical uncompressed bytes.
   - `raw_preserving`: retains original wire slice alongside parsed fields for forensic replay.
3. **Streaming framing:**
   - v0.1 core parsers remain complete-frame safe.
   - v0.2 streaming API uses explicit **`NeedMore(Option<usize>)`** continuation return (`Ok((item, consumed))`, `NeedMore(hint)`, `Err(SecError)`) for TCP protocols (`HTTP/1.1`, `TLS` records, `SSH`, `Modbus TCP`, `BGP`).
4. **Compiler & backend:**
   - Rewrite compiler frontend and runtime in **native Rust** (`wimp-rs/` Cargo workspace) with **zero external dependencies** in `wimp-core` and `wimp-runtime` (fast builds, low supply-chain attack surface, clean offline mode).
   - Primary codegen target: **readable, standalone Rust source** + **panic-safe C11/C++17 ABI (`cdylib` + header)** + **`maturin`-ready Python wheel**. Cranelift remains an optional Phase 2 native JIT/dev backend.
5. **Security boundary honesty:**
   - Pure declarative, no-IO `packet` specs (no `build.rs` / proc-macros in registry packages).
   - Constant-time execution and memory erasure remain **explicit non-goals** until verified at IR/assembly level.

## 2. Five-Way Gate 0 Comparison

| Criterion | `wimp` (Target) | Rust (`nom`/`deku`) | Zeek Spicy | Kaitai Struct | EverParse (`3D`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Bidirectional parse + build | Yes (declared mode) | `deku` yes; `nom` parse-only | Parse-focused | Python/Java (`v0.11+`); partial elsewhere | Yes (F*/C/Rust) |
| Zero-copy views | Yes (cursor / single-borrow) | Yes (lifetimes) | Incremental stream | Partial | Yes |
| Built-in `untrusted` default + safe sinks | Yes (language rule) | Library wrappers only | No | No | No |
| Built-in `!T` secret leak blocking + `unseal ... because` *(was `reveal()`)* | Yes (compile error + audit) | Library wrappers only | No | No | No |
| SARIF audit manifest | Yes (`lang audit`) | No | No | No | No |
| Streaming TCP | `NeedMore(n)` (M1/M2) | `nom::streaming` | Native | Limited | Partial |
| Formal proofs | Planned (Kani/Z3 M2) | External (`kani`) | No | No | Native (F*/Z3) |
| Toolchain weight | Lightweight (zero-dep Rust) | Medium (`cargo`) | Heavy (C++/CMake/Zeek) | JVM (`ksc`) | Very heavy (F*/Z3/KaRaMeL) |

## 3. Why Continue (vs Stop Rule)
No single existing tool combines bidirectional strict/budgeted binary parsing + language-default `untrusted` sink enforcement + compile-time `secret` leak blocking + SARIF audit manifests + zero-dep readable Rust/C eject hatch. Building M1 (`wimp-rs`) tests whether the combined ergonomics and native performance hold up under real benchmarks.
