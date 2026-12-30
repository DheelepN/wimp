# SPDX-License-Identifier: MIT OR Apache-2.0
"""Python reference mirror of wimp_runtime::validators_ext (StrictJson, SafeUrl,
PublicIpAddr, StrictUtf8, EmailAddr) for differential testing and demos."""
from __future__ import annotations

import ipaddress
import json
import re
from urllib.parse import urlsplit

from .runtime import Hostname, SecError

_BAD_BIDI_SET = {0x200E, 0x200F, 0x061C, 0xFEFF} | set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
_EMAIL_LOCAL_RE = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")


def _no_dup_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise SecError("duplicate object key forbidden in strict JSON")
        out[k] = v
    return out


def _no_const(tok: str) -> None:
    raise SecError(f"JSON constant {tok} forbidden")


def parse_strict_json(raw: bytes, *, max_depth: int = 32, max_items: int = 4096) -> object:
    if len(raw) > 1_048_576:
        raise SecError("JSON exceeds 1 MiB cap")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise SecError("UTF-8 BOM forbidden in strict JSON")
    try:
        txt = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise SecError("invalid UTF-8 in JSON") from exc
    # Reject lone UTF-16 surrogates and \u0000 escapes (properly skipping escaped backslashes)
    i = 0
    while i < len(txt):
        if txt[i] == "\\":
            if i + 1 >= len(txt):
                break
            nxt = txt[i + 1]
            if nxt == "u" and i + 5 < len(txt):
                try:
                    u = int(txt[i + 2 : i + 6], 16)
                except ValueError as exc:
                    raise SecError("invalid unicode escape") from exc
                if u == 0:
                    raise SecError("NUL escape forbidden in strict JSON")
                if 0xD800 <= u <= 0xDBFF:
                    if i + 11 >= len(txt) or txt[i + 6 : i + 8] != "\\u":
                        raise SecError("lone UTF-16 high surrogate in JSON")
                    try:
                        low = int(txt[i + 8 : i + 12], 16)
                    except ValueError as exc:
                        raise SecError("invalid unicode escape") from exc
                    if not (0xDC00 <= low <= 0xDFFF):
                        raise SecError("invalid UTF-16 low surrogate in JSON")
                    i += 12
                    continue
                if 0xDC00 <= u <= 0xDFFF:
                    raise SecError("lone UTF-16 low surrogate in JSON")
                i += 6
                continue
            i += 2
            continue
        i += 1
    try:
        obj = json.loads(txt, object_pairs_hook=_no_dup_pairs, parse_constant=_no_const)
    except json.JSONDecodeError as exc:
        raise SecError(f"invalid strict JSON: {exc.msg}") from exc
    # Depth and item caps
    stack: list[tuple[object, int]] = [(obj, 0)]
    items = 0
    while stack:
        val, d = stack.pop()
        if d > max_depth:
            raise SecError("JSON nesting depth exceeds budget")
        items += 1
        if items > max_items:
            raise SecError("JSON item count exceeds budget")
        if isinstance(val, dict):
            for v in val.values():
                stack.append((v, d + 1))
        elif isinstance(val, list):
            for v in val:
                stack.append((v, d + 1))
    return obj


def _looks_obfuscated_ip(host: str) -> bool:
    parts = host.split(".")
    if all(p and (p.isdigit() or p.lower().startswith("0x")) for p in parts):
        if len(parts) != 4:
            return True
        if any(p.lower().startswith("0x") or (len(p) > 1 and p.startswith("0")) for p in parts):
            return True
    return False


def _is_disallowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_disallowed_ip(ip.ipv4_mapped)
        raw_b = ip.packed
        s0 = int.from_bytes(raw_b[0:2], "big")
        s1 = int.from_bytes(raw_b[2:4], "big")
        s2 = int.from_bytes(raw_b[4:6], "big")
        # Strict IANA Global Unicast allowlist (2000::/3), excluding special-purpose prefixes.
        not_global_unicast = (s0 & 0xE000) != 0x2000
        is_special_2001 = s0 == 0x2001 and (
            s1 == 0x0DB8
            or s1 == 0x0000
            or (s1 == 0x0002 and s2 == 0)
            or (s1 & 0xFFF0) == 0x0010
        )
        return (
            ip.is_loopback
            or ip.is_unspecified
            or ip.is_multicast
            or not_global_unicast
            or is_special_2001
            or s0 == 0x2002
        )
    o = ip.packed
    a, b, c = o[0], o[1], o[2]
    return (
        a == 0
        or a == 10
        or (a == 100 and 64 <= b <= 127)
        or a == 127
        or (a == 169 and b == 254)
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 0 and c in (0, 2))
        or (a == 192 and b == 168)
        or (a == 198 and b in (18, 19))
        or (a == 198 and b == 51 and c == 100)
        or (a == 203 and b == 0 and c == 113)
        or a >= 224
    )


def parse_public_ip(value: str) -> str:
    if not value or len(value) > 64 or "%" in value or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in value):
        raise SecError("invalid IP format")
    if _looks_obfuscated_ip(value):
        raise SecError("obfuscated numeric/octal/hex/short IPv4 forbidden")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError as exc:
        raise SecError("not a canonical public IP") from exc
    if _is_disallowed_ip(ip):
        raise SecError("non-public IP address blocked")
    return str(ip)


def parse_ip_addr(value: str) -> str:
    """Canonical IPv4/IPv6 validator allowing private ranges (blocks obfuscation & zone IDs)."""
    if not value or len(value) > 64 or "%" in value or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in value):
        raise SecError("invalid IP format")
    if _looks_obfuscated_ip(value):
        raise SecError("obfuscated numeric/octal/hex/short IPv4 forbidden")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError as exc:
        raise SecError("not a canonical IPv4/IPv6 address") from exc
    return str(ip)


def parse_cidr(value: str) -> str:
    """Canonical masked IPv4/IPv6 CIDR validator (host bits must be zero)."""
    if not value or len(value) > 68 or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in value):
        raise SecError("invalid CIDR length or whitespace")
    if value.count("/") != 1:
        raise SecError("CIDR requires exactly one '/'")
    ip_s, pfx_s = value.split("/", 1)
    ip_canon = parse_ip_addr(ip_s)
    if not pfx_s or not pfx_s.isascii() or not pfx_s.isdigit():
        raise SecError("CIDR prefix length must be ASCII digits")
    if len(pfx_s) > 1 and pfx_s.startswith("0"):
        raise SecError("leading zero forbidden in CIDR prefix length")
    ip = ipaddress.ip_address(ip_canon)
    max_bits = 32 if isinstance(ip, ipaddress.IPv4Address) else 128
    pfx = int(pfx_s)
    if pfx > max_bits:
        raise SecError("CIDR prefix length exceeds address width")
    try:
        net = ipaddress.ip_network(f"{ip_canon}/{pfx}", strict=True)
    except ValueError as exc:
        raise SecError("non-canonical CIDR: host bits must be zero") from exc
    return str(net)


def cidr_contains(cidr: str, ip: str) -> bool:
    net = ipaddress.ip_network(parse_cidr(cidr), strict=True)
    addr = ipaddress.ip_address(parse_ip_addr(ip))
    return type(net.network_address) is type(addr) and (addr in net)


def parse_safe_url(value: str) -> str:
    if not value or len(value) > 2048:
        raise SecError("URL empty or exceeds 2048 bytes")
    if any(ord(c) <= 0x20 or ord(c) == 0x7F or c == "\\" for c in value) or "#" in value:
        raise SecError("disallowed char or fragment in SafeUrl")
    if "://" not in value:
        raise SecError("SafeUrl requires scheme://")
    scheme = value.split("://", 1)[0].lower()
    if scheme not in ("http", "https"):
        raise SecError("only http:// and https:// schemes allowed")
    try:
        sp = urlsplit(value)
    except ValueError as exc:
        raise SecError("malformed URL") from exc
    if "@" in sp.netloc or not sp.hostname:
        raise SecError("userinfo '@' or missing host forbidden in SafeUrl")
    if sp.netloc.endswith(":"):
        raise SecError("empty URL port forbidden")
    try:
        port = sp.port
    except ValueError as exc:
        raise SecError("invalid URL port") from exc
    if port == 0:
        raise SecError("port 0 forbidden")
    host = sp.hostname.lower()
    host_no_dot = host[:-1] if host.endswith(".") else host
    if not host_no_dot or "%" in host:
        raise SecError("invalid URL host")
    if host_no_dot == "localhost" or host_no_dot.endswith((".localhost", ".local", ".internal")):
        raise SecError("internal/localhost domain blocked (SSRF)")
    if _looks_obfuscated_ip(host_no_dot):
        raise SecError("obfuscated IP blocked (SSRF)")
    try:
        ip = ipaddress.ip_address(host_no_dot)
    except ValueError:
        ip = None
    if ip is not None:
        if _is_disallowed_ip(ip):
            raise SecError("non-public IP blocked (SSRF)")
        if host.endswith("."):
            raise SecError("trailing dot forbidden on IP literal (SSRF)")
    else:
        Hostname.parse(host)
    return value


def parse_strict_utf8(raw: bytes) -> str:
    if len(raw) > 1_048_576:
        raise SecError("StrictUtf8 exceeds 1 MiB cap")
    try:
        s = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise SecError("invalid UTF-8") from exc
    for c in s:
        o = ord(c)
        if (o < 0x20 and c not in "\t\n\r") or o == 0x7F or o in _BAD_BIDI_SET:
            raise SecError("control, ANSI ESC, BOM, or bidi mark forbidden in StrictUtf8")
    return s


def parse_email_addr(value: str) -> str:
    if not value or len(value) > 254 or any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in value):
        raise SecError("invalid EmailAddr bytes/length")
    if value.count("@") != 1:
        raise SecError("EmailAddr requires single '@'")
    local, domain = value.split("@", 1)
    if not _EMAIL_LOCAL_RE.match(local) or local.startswith(".") or local.endswith(".") or local.startswith("-") or ".." in local:
        raise SecError("invalid EmailAddr local part")
    dom = Hostname.parse(domain).value
    if "." not in dom:
        raise SecError("email domain must contain a dot")
    return f"{local}@{dom.lower()}"
