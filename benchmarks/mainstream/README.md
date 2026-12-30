# Mainstream Security Tool Evaluations — Wave 1

Reproducible, strictly local/loopback evaluations comparing **WIMP™ `v0.3.0-alpha.1`** (`wimp-rs` + `libwimp_runtime.so` + `.wimp` guards) against **9 mainstream open-source security tools** across **20+ pinned versions**.

> **Scope & framing honesty:** **WIMP™ is NOT a replacement for latest standalone `Nginx 1.27.5` or `HAProxy 3.1.17`** — both blocked our `pipeline_te_cl_desync` probe on their own via upstream patches. Seven tools (`tshark`, `tcpdump`, `Suricata`, `Zeek`, `Nginx`, `HAProxy`, `OpenSSL`) were tested **side-by-side** against WIMP™; only **`dig` and `Nmap`** were tested **wrapped behind** WIMP™ (`7/7` and `5/5` blocked before exec). Observed discrepancies are logged in [`POTENTIAL_FINDINGS.md`](POTENTIAL_FINDINGS.md) and are **not** claimed as new CVEs.

## Summary Results (with Honest Classification)

| Harness | Tool Versions Tested | Classification (Honest Label) | Key Result | Raw JSON |
| :--- | :--- | :--- | :--- | :--- |
| **BIND `dig` + Nmap** | `DiG 9.18.39`, `Nmap 7.80` | **Known option-injection class** *(WIMP™ wrapped in front)* | Unvalidated `dig -f` and `nmap -iL` both leaked synthetic dummy file lines (no shell); WIMP™ blocked **`7/7`** (`dig`) &amp; **`5/5`** (`nmap`), stripped ANSI/CRLF/bidi, neutralized CSV formulas | [`dig_nmap_report.json`](dig_nmap_report.json) |
| **Nginx + HAProxy** | `Nginx 1.18.0`–`1.27.5` (6 vers), `HAProxy 2.4.30`–`3.1.17` (6 vers) | **Legacy bug (`1.20`/`2.4.36`) · Protocol ambiguity / normalization diff (`1.27.5`/`3.1.17`)** *(NOT a new CVE in latest)* | Older `1.20` &amp; `2.4.36` forwarded `XGET /victim`; latest `1.27.5` rejected (`400`) &amp; `3.1.17` blocked desync by normalizing CL+TE → TE (both rewrote bare `\n`→`\r\n` forwarding `X-Smug: 1`). WIMP™ rejected **`12/13`** strictly | [`nginx_haproxy_report.json`](nginx_haproxy_report.json) · [`proxy_backend_bytes.json`](proxy_backend_bytes.json) |
| **Suricata + Zeek** | `Suricata 6.0.4`–`8.0.9` (4 vers), `Zeek 6.0.4`–`9.0.2` (4 vers) | **Default-config / scope difference** *(no ET Open rules; triage pending on Zeek 9.0.2)* | WIMP™ valid `3/3`, rejected `9/10` (+ `1` `need_more`); Suricata default `eve.json` flagged `3/10` (all 4 vers); Zeek `weird.log` `3/10 → 4/10 → 5/10` | [`suricata_zeek_report.json`](suricata_zeek_report.json) |
| **Wireshark (`tshark`) + `tcpdump`** | `tshark 3.6.2`, `tcpdump 4.99.1` | **Dissector vs strict rejector scope difference** | WIMP™ valid `9/9`, adversarial rejected `11/12` (+ `1` `need_more`), containers `2/2`, `triage` `3.8 ms`, `0` ANSI/bidi leaks; `tshark` flagged `2/12` | [`tshark_tcpdump_report.json`](tshark_tcpdump_report.json) |
| **OpenSSL (`asn1parse` + TLS)** | `OpenSSL 1.1.1w`, `3.0.2`, `3.1.8`, `3.3.7` (4 gens) | **Permissive CLI parsing vs strict DER** *(known `asn1parse` behavior)* | ASN.1 valid `3/3` both; adversarial DER rejected: WIMP™ **`6/6`** (strict `consumed == len`), OpenSSL `4/6` (all 4 gens); TLS 1-byte `NeedMore` **`71/71`** | [`openssl_report.json`](openssl_report.json) |
| **20-Version Docker Matrix** | `nginx`, `haproxy`, `suricata`, `zeek`, `openssl` | **Historical regression matrix** | Full pinned historical + current image matrix (`--rm`, loopback-only) | [`multiversion_matrix.json`](multiversion_matrix.json) |

## Reproducing (`make wave1`)

Full contract &amp; pinned tags: **[`WAVE1_MANIFEST.md`](WAVE1_MANIFEST.md)**

```bash
make wave1-quick    # dig/nmap + openssl (skips missing binaries)
make wave1          # all installed native Wave 1 suites
make wave1-docker   # pinned 20-version Docker matrix (requires docker)
make wave1-proxy    # raw upstream TCP backend-bytes probe (requires docker)
```
