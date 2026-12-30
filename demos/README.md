# WIMP Deep Production Demos (v0.3)

Six runnable demos covering WIMP's core production boundaries and extended library validators (`StrictJson`, `SafeUrl`, `PublicIpAddr`, `StrictUtf8`, `EmailAddr`, `sink http|sql|fs`, `--strict-eof`):

| # | Demo | Files | Boundary Covered |
|---|------|-------|------------------|
| 1 | Edge / API Gateway Pre-Filter | `edge_gateway.wimp` | HTTP/1.1 smuggling, TLS ClientHello 1-byte `NeedMore`, `--strict-eof` |
| 2 | AI Agent / MCP Boundary Firewall | `ai_agent_firewall.wimp` | `StrictJson`, `SafeUrl` (SSRF), `PublicIpAddr`, `Hostname`, `ConfinedPath`, `EmailAddr`, `StrictUtf8`, `LogSafeText`, `CsvSafeCell`, `sink exec\|http\|sql\|fs\|log\|csv`, `!bytes`, `unseal ... because` |
| 3 | OT / ICS & Embedded Firmware Safety Gateway | `ot_ics_gateway.wimp` | `Modbus TCP`, `DNP3`, `MQTT` + C11 `-Werror` header (`wimp build --target c-header`) |
| 4 | Zero-Trust M2M / C2CPO Epoch-Rotating Codec *(prototype)* | `m2m_order.wsec`, `c2cpo_m2m_demo.py` | HMAC-SHA256 rotating field order, wire tag IDs, magic, and strict EOF across epochs `E1`/`E2`/`E3` (research prototype — NOT peer-reviewed crypto) |
| 5 | Air-Gapped SOC & Binary Triage Pipeline | `soc_binary_triage.wimp` | `PCAP`, `PCAPNG`, `ELF64`, `PE/COFF`, `ZIP`, `ASN.1 DER` + sanitized `LogSafeText`/`CsvSafeCell` exits |
| 6 | Polyglot Drop-In ("Replace One Parser") | `scripts/bench_deep_demos.py` | `ctypes` calling `libwimp_runtime.so` (`wimp_validate_ext_json` & `wimp_parse_json`) from Python |

## Quick Run

```bash
wimp check demos/edge_gateway.wimp
wimp check demos/ai_agent_firewall.wimp
wimp check demos/ot_ics_gateway.wimp
wimp check demos/m2m_order.wsec
wimp check demos/soc_binary_triage.wimp

wimp parse --strict-eof strict_json 'text:{"a":1}'
wimp parse safe_url 'text:http://169.254.169.254/latest/meta-data/'
python3 demos/c2cpo_m2m_demo.py
python3 scripts/bench_deep_demos.py
```

> **Honesty notice:** `demos/c2cpo_m2m_demo.py` is a research prototype demonstrating dynamic epoch wire-grammar rotation from a single `.wsec` schema; it is **not** peer-reviewed production cryptography.
