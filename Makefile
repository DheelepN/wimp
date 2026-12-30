# SPDX-License-Identifier: MIT OR Apache-2.0
# Single entry points for testing and reproducing WIMP v0.3 benchmarks & Wave 1 evaluations.

.PHONY: test repro wave1 wave1-quick wave1-native wave1-docker wave1-proxy

test:
	cargo test --locked --offline --manifest-path wimp-rs/Cargo.toml --release --workspace
	python3 -m unittest discover -s tests -q

repro:
	bash scripts/reproduce.sh

# Runs whichever quick local Wave 1 checks have tools installed (dig/nmap/openssl)
wave1-quick:
	bash scripts/mainstream/run_wave1.sh --quick

# Runs native Wave 1 scripts (tshark/tcpdump, suricata/zeek, nginx/haproxy, dig/nmap, openssl)
wave1-native:
	bash scripts/mainstream/run_wave1.sh --native

# Runs pinned 20-version Docker matrix (requires docker)
wave1-docker:
	bash scripts/mainstream/run_wave1.sh --docker

# Runs raw upstream TCP backend-bytes & pipelined desync probe (requires docker)
wave1-proxy:
	bash scripts/mainstream/run_wave1.sh --proxy

# Default Wave 1 entry point (builds WIMP offline, then runs available native checks)
wave1: wave1-native
