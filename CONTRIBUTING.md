# Contributing

Thank you for helping harden **WIMP (Wire Integrity & Memory-safe Programming)** *(internal prototype crates/modules still under `seclang` / `seclang-rs` until `v0.2.0` rename)*.

## License & DCO
- Dual-licensed under **`MIT OR Apache-2.0`**.
- All commits must carry a **Developer Certificate of Origin (DCO)** sign-off:
  ```bash
  git commit -s -m "fix(http1): reject bare CR in request target"
  ```
- By signing off, you certify you have the right to submit the work under `MIT OR Apache-2.0` (no corporate CLA required).

## Ground Rules
- **Pure declarative specs:** `packet` specs must remain pure, bounded, and IO-free (no compile-time code execution).
- **Anti-hype rule:** Benchmarks must include raw JSON/scripts, hardware/compiler metadata, failures, and comparisons where alternatives beat `seclang`. Never claim constant-time execution, memory erasure, or external-audit status unless independently verified.
- **Zero-dependency core:** Keep `seclang-core` and `seclang-runtime` dependency-free unless an RFC is accepted.
- **Security reports:** Never file public issues for vulnerabilities — see `SECURITY.md`.

## Local Checks
```bash
# Python prototype matrix (1,549 tests)
python -m unittest discover -s tests -q

# Native Rust workspace (WSL2 / Linux / macOS / Windows)
cargo clippy --manifest-path seclang-rs/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path seclang-rs/Cargo.toml --release
cargo build --manifest-path seclang-rs/Cargo.toml --release --workspace

# Formal SMT proofs (requires z3)
python3 proofs/all_kernels_z3.py
```
