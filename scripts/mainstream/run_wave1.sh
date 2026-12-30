#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Single reproducible entry point for Wave 1 mainstream security tool evaluations.
# Usage:
#   bash scripts/mainstream/run_wave1.sh --quick    # dig/nmap + openssl (if installed)
#   bash scripts/mainstream/run_wave1.sh --native   # all installed native Wave 1 suites
#   bash scripts/mainstream/run_wave1.sh --docker   # pinned multi-version Docker matrix
#   bash scripts/mainstream/run_wave1.sh --proxy    # raw upstream TCP backend-bytes probe
#   bash scripts/mainstream/run_wave1.sh --all      # native + docker + proxy
set -euo pipefail

MODE="${1:---native}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/wimp-target}"
WIMP_BIN="$CARGO_TARGET_DIR/release/wimp"
if [ ! -x "$WIMP_BIN" ]; then
    echo "=== Building wimp-rs release (zero external crates, offline) ==="
    cargo build --locked --offline --manifest-path wimp-rs/Cargo.toml --release --workspace
fi

# Wave 1 Python scripts default to /tmp/wimp-target/release/wimp; link if absent.
if [ ! -e /tmp/wimp-target ] && [ -d "$CARGO_TARGET_DIR" ]; then
    ln -sfn "$CARGO_TARGET_DIR" /tmp/wimp-target
fi
export WIMP_BIN
export WIMP_SO="$CARGO_TARGET_DIR/release/libwimp_runtime.so"

echo "=== WIMP Wave 1 Reproducibility Runner (mode=$MODE) ==="
echo "wimp_bin=$WIMP_BIN"
echo "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
uname -a
python3 --version
for tool in tshark tcpdump suricata zeek nginx haproxy dig nmap openssl docker; do
    if command -v "$tool" >/dev/null 2>&1; then
        echo "found: $tool ($(command -v "$tool"))"
    fi
done

run_if_present() {
    local label="$1"
    local script="$2"
    shift 2
    for req in "$@"; do
        if ! command -v "$req" >/dev/null 2>&1; then
            echo "SKIP $label (missing required binary: $req)"
            return 0
        fi
    done
    echo "=== RUN $label ($script) ==="
    python3 "$script"
}

run_native() {
    run_if_present "dig+nmap" "scripts/mainstream/bench_dig_nmap.py" dig nmap
    run_if_present "openssl" "scripts/mainstream/bench_openssl.py" openssl
    run_if_present "tshark+tcpdump" "scripts/mainstream/bench_tshark_tcpdump.py" tshark tcpdump
    run_if_present "suricata+zeek" "scripts/mainstream/bench_suricata_zeek.py" suricata
    run_if_present "nginx+haproxy" "scripts/mainstream/bench_nginx_haproxy.py" nginx haproxy
}

run_quick() {
    run_if_present "dig+nmap" "scripts/mainstream/bench_dig_nmap.py" dig nmap
    run_if_present "openssl" "scripts/mainstream/bench_openssl.py" openssl
}

case "$MODE" in
    --quick)
        run_quick
        ;;
    --native)
        run_native
        ;;
    --docker)
        echo "=== RUN multi-version Docker matrix ==="
        python3 scripts/mainstream/bench_multiversion_docker.py
        ;;
    --proxy)
        echo "=== RUN proxy raw backend-bytes & desync probe ==="
        python3 scripts/mainstream/check_proxy_backend_bytes.py
        ;;
    --all)
        run_native
        python3 scripts/mainstream/bench_multiversion_docker.py
        python3 scripts/mainstream/check_proxy_backend_bytes.py
        ;;
    *)
        echo "unknown mode: $MODE (expected --quick|--native|--docker|--proxy|--all)" >&2
        exit 2
        ;;
esac

echo "=== WAVE1_COMPLETE (mode=$MODE) ==="
