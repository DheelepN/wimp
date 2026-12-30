# Mainstream Security Tool Evaluations — Wave 1

Reproducible, strictly local/loopback evaluations comparing **WIMP `v0.3.0-alpha.1`** (`wimp-rs` + `libwimp_runtime.so` + `.wimp` guards) against **9 mainstream open-source security tools** across **20+ pinned versions**.

> **Scope & framing honesty:** **WIMP™ is NOT a replacement for latest standalone `Nginx 1.27.5` or `HAProxy 3.1.17`** — both blocked our `pipeline_te_cl_desync` probe on their own via upstream patches. Seven tools (`tshark`, `tcpdump`, `Suricata`, `Zeek`, `Nginx`, `HAProxy`, `OpenSSL`) were tested **side-by-side** against WIMP™; only **`dig` and `Nmap`** were tested **wrapped behind** WIMP™ (`7/7` and `5/5` blocked before exec). Observed discrepancies are logged in [`POTENTIAL_FINDINGS.md`](POTENTIAL_FINDINGS.md) and are **not** claimed as new CVEs. WIMP™'s value is strict rejection by default where tools stay permissive (`dig`, `Nmap`, `json.loads`, `Suricata`, `Zeek`, `tshark`, `OpenSSL`, older LTS proxies), preventing silent cross-layer normalization mismatches (`Nginx 1.27.5` ↔ `HAProxy 3.1.17`), and embedding cleanly as a zero-dep C11/Python/Wasm guard.

## Summary Results

| Harness | Tool Versions Tested | Key Result | Raw JSON |
| :--- | :--- | :--- | :--- |
| **Wireshark (`tshark`) + `tcpdump`** | `tshark 3.6.2`, `tcpdump 4.99.1` | WIMP valid `9/9`, adversarial rejected `11/12` (+ `1` `need_more`), containers `2/2`, `triage` `3.8 ms`, `0` ANSI/bidi leaks; `tshark` flagged `2/12` | [`tshark_tcpdump_report.json`](tshark_tcpdump_report.json) |
| **Suricata + Zeek** | `Suricata 6.0.4`–`8.0.9` (4 vers), `Zeek 6.0.4`–`9.0.2` (4 vers) | WIMP valid `3/3`, adversarial rejected `9/10` (+ `1` `need_more`); Suricata default `eve.json` flagged `3/10` (all 4 vers); Zeek `weird.log` `3/10 → 4/10 → 5/10` | [`suricata_zeek_report.json`](suricata_zeek_report.json) |
| **Nginx + HAProxy** | `Nginx 1.18.0`–`1.27.5` (6 vers), `HAProxy 2.4.30`–`3.1.17` (6 vers) | Valid `3/3` all; smuggling rejected: WIMP **`12/13`**, Nginx `8/13 → 11/13` (`1.22+`), HAProxy `7/13` (all 6 vers); live proxy differentials persist | [`nginx_haproxy_report.json`](nginx_haproxy_report.json) |
| **BIND `dig` + Nmap** | `DiG 9.18.39`, `Nmap 7.80` | Unvalidated `dig -f` and `nmap -iL` both leaked synthetic dummy file lines (no shell); WIMP guard blocked **`7/7`** (`dig`) and **`5/5`** (`nmap`), stripped ANSI/CRLF/bidi, neutralized CSV formulas | [`dig_nmap_report.json`](dig_nmap_report.json) |
| **OpenSSL (`asn1parse` + TLS)** | `OpenSSL 1.1.1w`, `3.0.2`, `3.1.8`, `3.3.7` (4 gens) | ASN.1 valid `3/3` both; adversarial DER rejected: WIMP **`6/6`** (strict `consumed == len`), OpenSSL `4/6` (all 4 gens); TLS 1-byte `NeedMore` **`71/71`** | [`openssl_report.json`](openssl_report.json) |
| **20-Version Docker Matrix** | `nginx`, `haproxy`, `suricata`, `zeek`, `openssl` | Full pinned historical + current image matrix (`--rm`, loopback-only) | [`multiversion_matrix.json`](multiversion_matrix.json) |

## Reproducing

Scripts live in [`scripts/mainstream/`](../../scripts/mainstream/):
- `bench_tshark_tcpdump.py`
- `bench_suricata_zeek.py`
- `bench_nginx_haproxy.py`
- `bench_dig_nmap.py`
- `bench_openssl.py`
- `bench_multiversion_docker.py`
