"""Auto-generated drop-in Python wrapper by seclang v0.1 from `specs\dns.sec`.

Packets: ['DnsHeader', 'DnsMessage', 'DnsName']
Functions: ['lookup']
"""

from __future__ import annotations

from seclang.runtime import (
    ConfinedPath,
    CsvSafeCell,
    DnsMessage,
    Hostname,
    Http1Request,
    LogSafeText,
    Secret,
    SecError,
    TlsClientHello,
    explicit_eq,
    parse_pcap,
    parse_pcapng,
    reveal,
    safe_exec,
)

def validate_dns_query(raw: bytes, *, expand_budget: int = 4096) -> Hostname:
    """Parse a DNS message strictly and return a validated Hostname."""
    if not isinstance(raw, bytes):
        raise TypeError("immutable `bytes` required (bytearray rejected for aliasing safety)")
    msg = DnsMessage.parse(raw, expand_budget=expand_budget)
    if not msg.questions:
        raise SecError("no DNS question present")
    return Hostname.parse(msg.questions[0].labels)

__all__ = [
    "ConfinedPath", "CsvSafeCell", "DnsMessage", "Hostname", "Http1Request",
    "LogSafeText", "Secret", "SecError", "TlsClientHello", "explicit_eq",
    "parse_pcap", "parse_pcapng", "reveal", "safe_exec", "validate_dns_query",
]
