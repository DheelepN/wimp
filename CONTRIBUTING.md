# Contributing

Thank you for helping harden **WIMP™ (Wire Integrity & Memory-safe Programming)** (`wimp` Python reference + `wimp-rs` native Rust workspace, `v0.3.0-alpha.1`).

## License & DCO
- Dual-licensed under **`MIT OR Apache-2.0`**.
- All commits must carry a **Developer Certificate of Origin (DCO)** sign-off:
  ```bash
  git commit -s -m "fix(http1): reject bare CR in request target"
  ```
- By signing off, you certify you have the right to submit the work under `MIT OR Apache-2.0` (no corporate CLA required).

## Ground Rules
- **Pure declarative specs:** `wire` specs must remain pure, bounded, and IO-free (no compile-time code execution).
- **Anti-hype rule:** Benchmarks must include raw JSON/scripts, hardware/compiler metadata, failures, and comparisons where alternatives beat `wimp`. Never claim constant-time execution, memory erasure, or external-audit status unless independently verified.
- **Zero-dependency core:** Keep `wimp-core` and `wimp-runtime` dependency-free unless an RFC is accepted.
- **Security reports:** Never file public issues for vulnerabilities — see `SECURITY.md`.

## Local Checks
```bash
# Python reference matrix (1,585 tests)
python -m unittest discover -s tests -q

# Native Rust workspace (WSL2 / Linux / macOS / Windows)
cargo clippy --manifest-path wimp-rs/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path wimp-rs/Cargo.toml --release
cargo build --manifest-path wimp-rs/Cargo.toml --release --workspace

# Formal SMT proofs (requires z3; 23/23 UNSAT)
python3 proofs/all_kernels_z3.py
python3 proofs/validators_ext_z3.py
```
