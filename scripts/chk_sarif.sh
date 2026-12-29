#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR=/tmp/seclang-target
cd /mnt/c/Users/dheel/Documents/Phd/Research/seclang
cargo build --manifest-path seclang-rs/Cargo.toml --release --bin seclang
/tmp/seclang-target/release/seclang audit specs/dns.sec sarif | python3 -m json.tool | head -n 40
/tmp/seclang-target/release/seclang audit specs/dns.sec json | python3 -m json.tool
