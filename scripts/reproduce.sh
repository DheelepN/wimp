#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Single-command reproducible verification script for WIMP v0.3.
# Runs entirely offline once Cargo crates are vendored/cached; zero external network targets.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/wimp-target}"

echo "=== Environment ==="
uname -a
python3 --version
rustc --version
gcc --version | head -n 1

echo "=== [1/7] Rust clippy (-D warnings) ==="
cargo clippy --locked --offline --manifest-path wimp-rs/Cargo.toml --all-targets -- -D warnings

echo "=== [2/7] Rust release tests & build ==="
cargo test --locked --offline --manifest-path wimp-rs/Cargo.toml --release --workspace
cargo build --locked --offline --manifest-path wimp-rs/Cargo.toml --release --workspace

export WIMP_BIN="$CARGO_TARGET_DIR/release/wimp"
export WIMP_SO="$CARGO_TARGET_DIR/release/libwimp_runtime.so"

echo "=== [3/7] Verify all .wsec/.wimp specs & registry SHA-256 ==="
for f in specs/*.wsec specs/*.wimp demos/*.wsec demos/*.wimp; do
    "$WIMP_BIN" check "$f" >/dev/null
    python3 -m wimp.cli check "$f" >/dev/null
done
python3 - <<'PY'
import hashlib, json, pathlib
idx = json.loads(pathlib.Path("docs/registry/index.json").read_text(encoding="utf-8"))
bad = [p["file"] for p in idx["packages"] if hashlib.sha256(pathlib.Path(p["file"]).read_bytes()).hexdigest() != p["sha256"]]
assert not bad, f"registry hash mismatch: {bad}"
print(f"REGISTRY_OK={len(idx['packages'])}")
PY

echo "=== [4/7] Python unittest suite ==="
python3 -m unittest discover -s tests -q

echo "=== [5/7] Z3 QF_BV formal proofs (23/23 UNSAT) ==="
python3 proofs/all_kernels_z3.py
python3 proofs/validators_ext_z3.py >/dev/null

echo "=== [6/7] Deterministic Rust mutation fuzz (7M execs) ==="
"$WIMP_BIN" fuzz-validators 5000000
"$WIMP_BIN" fuzz 1000000
"$WIMP_BIN" fuzz-compiler 1000000

echo "=== [7/7] Deep demos bench + adversarial proof suite (ASan/UBSan/LSan + 25k diff fuzz) ==="
python3 scripts/bench_deep_demos.py
python3 scripts/deep_proof_suite.py

echo "=== REPRODUCE_PASS ==="
