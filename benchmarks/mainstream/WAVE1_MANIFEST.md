# Wave 1 Reproducibility Contract & Manifest

This manifest pins every script, image tag, host tool version, and test corpus source used in Wave 1 (`benchmarks/mainstream/`).

## Quick Entry Points

```bash
make wave1-quick    # dig/nmap + openssl (skips any missing binary)
make wave1          # all installed native Wave 1 suites
make wave1-docker   # pinned 20-version Docker matrix (requires docker)
make wave1-proxy    # raw upstream TCP backend-bytes probe (requires docker)
```

Equivalent direct call: `bash scripts/mainstream/run_wave1.sh --quick|--native|--docker|--proxy|--all`.

`run_wave1.sh` builds `wimp-rs` offline (`cargo build --locked --offline --release --workspace`), logs OS/Python/binary paths and UTC timestamp, and generates all synthetic test inputs **locally inside each script** (no external targets, no private credentials, no live network capture files).

> **Corpus honesty note:** `gitlab.com/wireshark/wireshark/-/raw/master/test/captures/{dns,http}.cap` returned `404` during setup; all Wave 1 captures, HTTP/1.1 messages, DER TLVs, and dummy text files are **deterministic synthetic corpora** built inside each script.

## Pinned Docker Image Tags

Used in [`scripts/mainstream/bench_multiversion_docker.py`](../../scripts/mainstream/bench_multiversion_docker.py) and [`check_proxy_backend_bytes.py`](../../scripts/mainstream/check_proxy_backend_bytes.py) (`--rm`, loopback-only):

| Tool | Image Tags | Resolved Versions Recorded in Wave 1 |
| :--- | :--- | :--- |
| **Nginx** | `nginx:1.20-alpine`, `1.22-alpine`, `1.24-alpine`, `1.26-alpine`, `1.27-alpine` | `1.20.2`, `1.22.1`, `1.24.0`, `1.26.3`, `1.27.5` (+ host `1.18.0`) |
| **HAProxy** | `haproxy:2.4-alpine`, `2.6-alpine`, `2.8-alpine`, `3.0-alpine`, `3.1-alpine` | `2.4.36`, `2.6.39`, `2.8.35`, `3.0.35`, `3.1.17` (+ host `2.4.30`) |
| **Suricata** | `jasonish/suricata:6.0`, `7.0`, `8.0` | `6.0.20`, `7.0.17`, `8.0.9` (+ host `6.0.4`) |
| **Zeek** | `zeek/zeek:6.0`, `7.0`, `8.0` | `6.0.4`, `7.0.9`, `8.0.12` (+ host `/opt/zeek/bin/zeek 9.0.2`) |
| **OpenSSL** | `alpine:3.16`, `3.18`, `3.20`, `3.21` | `1.1.1w`, `3.0.2`, `3.1.8`, `3.3.7` (host `3.0.2`) |

> **Tag pinning caveat:** Floating minor tags (e.g., `nginx:1.27-alpine`) were used rather than immutable `@sha256:...` digests; exact observed binary versions are saved inside [`multiversion_matrix.json`](multiversion_matrix.json) and [`proxy_backend_bytes.json`](proxy_backend_bytes.json).

## Host Native Tools (Ubuntu 22.04 WSL2)

- `tshark 3.6.2`, `tcpdump 4.99.1`, `suricata 6.0.4`, `zeek 9.0.2`, `nginx 1.18.0`, `haproxy 2.4.30`, `dig 9.18.39`, `nmap 7.80`, `openssl 3.0.2`.

## Scripts → Output Reports

| Script | Output JSON | Mode |
| :--- | :--- | :--- |
| `scripts/mainstream/bench_tshark_tcpdump.py` | `tshark_tcpdump_report.json` | Side-by-side |
| `scripts/mainstream/bench_suricata_zeek.py` | `suricata_zeek_report.json` | Side-by-side |
| `scripts/mainstream/bench_nginx_haproxy.py` | `nginx_haproxy_report.json` | Side-by-side |
| `scripts/mainstream/bench_dig_nmap.py` | `dig_nmap_report.json` | **WIMP™ wrapping tool** |
| `scripts/mainstream/bench_openssl.py` | `openssl_report.json` | Side-by-side |
| `scripts/mainstream/bench_multiversion_docker.py` | `multiversion_matrix.json` | Side-by-side (Docker) |
| `scripts/mainstream/check_proxy_backend_bytes.py` | `proxy_backend_bytes.json` | Raw TCP upstream capture (Docker) |
