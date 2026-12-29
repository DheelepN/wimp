#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR=/tmp/wimp-target
cd /mnt/c/Users/dheel/Documents/Phd/Research/wimp
cargo build --manifest-path wimp-rs/Cargo.toml --release --bin wimp
/tmp/wimp-target/release/wimp audit specs/dns.wimp sarif | python3 -m json.tool | head -n 40
/tmp/wimp-target/release/wimp audit specs/dns.wimp json | python3 -m json.tool
