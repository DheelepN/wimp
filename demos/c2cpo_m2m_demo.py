#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Demo 4: C2CPO Epoch-Rotating M2M Wire Codec (RESEARCH PROTOTYPE).

IMPORTANT HONESTY NOTICE:
  This is a functional research prototype illustrating the C2CPO §4.6 idea
  ("one static schema + rotating epoch wire grammar") over WIMP's `M2MOrder`
  layout (`demos/m2m_order.wsec`). It is NOT peer-reviewed production
  cryptography (no forward secrecy, no replay-window nonce cache, no constant-
  time Python guarantee). Do NOT deploy as a replacement for TLS 1.3 / Noise.

Properties demonstrated:
  1. Single `.wsec` logical schema (`M2MOrder`) compiled into distinct wire
     grammars per epoch (`E1`, `E2`, `E3`) from master key `K` via HMAC-SHA256:
       - deterministic per-epoch field permutation (order rotation)
       - deterministic per-epoch 1-byte wire tag IDs (unique bijection)
       - deterministic per-epoch 4-byte framing magic + 8-byte nonce binding
       - 16-byte truncated HMAC-SHA256 authentication tag (full frame)
  2. Strict decoding (`strict_eof`): rejects plaintext JSON, cross-epoch replay,
     bit-flip tampering, trailing unconsumed bytes, duplicate tags, unknown tags,
     and truncated frames.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import struct
import time
from dataclasses import dataclass

# Canonical logical fields matching demos/m2m_order.wsec
FIELD_SPECS: dict[str, str] = {
    "order_id": ">I",     # u32
    "symbol_id": ">H",    # u16
    "qty": ">I",          # u32
    "price_cents": ">Q",  # u64
    "side": ">B",         # u8 (0=buy, 1=sell)
    "flags": ">B",        # u8
}
FIELD_NAMES: tuple[str, ...] = tuple(FIELD_SPECS.keys())
HEADER_FMT = ">4sI8sB"  # magic(4) + epoch(4) + nonce(8) + field_count(1)
HEADER_LEN = struct.calcsize(HEADER_FMT)
TAG_LEN = 16  # 128-bit truncated HMAC-SHA256


class CodecError(ValueError):
    """Raised when an epoch-encoded M2M frame fails grammar or MAC checks."""


@dataclass(frozen=True)
class M2MOrder:
    order_id: int
    symbol_id: int
    qty: int
    price_cents: int
    side: int
    flags: int = 0

    def validate(self) -> None:
        if not (0 <= self.order_id <= 0xFFFFFFFF):
            raise CodecError("order_id out of u32 range")
        if not (0 <= self.symbol_id <= 0xFFFF):
            raise CodecError("symbol_id out of u16 range")
        if not (1 <= self.qty <= 0xFFFFFFFF):
            raise CodecError("qty must be 1..=u32::MAX")
        if not (0 <= self.price_cents <= 0xFFFFFFFFFFFFFFFF):
            raise CodecError("price_cents out of u64 range")
        if self.side not in (0, 1):
            raise CodecError("side must be 0 (buy) or 1 (sell)")
        if not (0 <= self.flags <= 0xFF):
            raise CodecError("flags out of u8 range")


@dataclass(frozen=True)
class EpochGrammar:
    epoch: int
    magic: bytes
    field_order: tuple[str, ...]
    name_to_tag: dict[str, int]
    tag_to_name: dict[int, str]
    mac_key: bytes


def derive_epoch_grammar(master_key: bytes, epoch: int) -> EpochGrammar:
    if len(master_key) < 16:
        raise CodecError("master_key must be at least 16 bytes")
    if not (0 <= epoch <= 0xFFFFFFFF):
        raise CodecError("epoch out of u32 range")
    seed = struct.pack(">8sI", b"C2CPO-E1", epoch)

    def subkey(label: bytes) -> bytes:
        return hmac.new(master_key, seed + label, hashlib.sha256).digest()

    magic = subkey(b"magic")[:4]
    mac_key = subkey(b"mac")

    # Deterministic permutation of field order via keyed SHA-256 sort keys
    perm_bytes = subkey(b"order")
    order_keys = [
        (hashlib.sha256(perm_bytes + name.encode("ascii")).digest(), name)
        for name in FIELD_NAMES
    ]
    order_keys.sort(key=lambda pair: pair[0])
    field_order = tuple(name for _, name in order_keys)

    # Deterministic unique 1-byte wire tag IDs (0x10..=0xEF)
    tag_src = subkey(b"tags")
    used: set[int] = set()
    name_to_tag: dict[str, int] = {}
    for idx, name in enumerate(field_order):
        cand = 0x10 + (tag_src[idx] % 0xE0)
        while cand in used:
            cand = 0x10 + ((cand - 0x10 + 1) % 0xE0)
        used.add(cand)
        name_to_tag[name] = cand
    tag_to_name = {v: k for k, v in name_to_tag.items()}
    return EpochGrammar(epoch, magic, field_order, name_to_tag, tag_to_name, mac_key)


def encode_order(master_key: bytes, epoch: int, order: M2MOrder, nonce: bytes) -> bytes:
    order.validate()
    if len(nonce) != 8:
        raise CodecError("nonce must be exactly 8 bytes")
    g = derive_epoch_grammar(master_key, epoch)
    parts = [struct.pack(HEADER_FMT, g.magic, epoch, nonce, len(g.field_order))]
    for name in g.field_order:
        val = getattr(order, name)
        parts.append(bytes([g.name_to_tag[name]]))
        parts.append(struct.pack(FIELD_SPECS[name], val))
    body = b"".join(parts)
    mac = hmac.new(g.mac_key, body, hashlib.sha256).digest()[:TAG_LEN]
    return body + mac


def decode_order(master_key: bytes, expected_epoch: int, frame: bytes) -> tuple[M2MOrder, bytes]:
    if len(frame) < HEADER_LEN + TAG_LEN:
        raise CodecError("frame truncated below header+mac minimum")
    g = derive_epoch_grammar(master_key, expected_epoch)
    body = frame[:-TAG_LEN]
    got_mac = frame[-TAG_LEN:]
    exp_mac = hmac.new(g.mac_key, body, hashlib.sha256).digest()[:TAG_LEN]
    if not hmac.compare_digest(got_mac, exp_mac):
        if frame[:1] in (b"{", b"[", b'"'):
            raise CodecError("plaintext JSON rejected on binary C2CPO wire")
        raise CodecError("HMAC-SHA256 verification failed (tampered or wrong epoch)")
    magic, frame_epoch, nonce, field_count = struct.unpack(HEADER_FMT, body[:HEADER_LEN])
    if magic != g.magic or frame_epoch != expected_epoch:
        raise CodecError("epoch grammar magic/epoch mismatch")
    if field_count != len(g.field_order):
        raise CodecError("unexpected field count for epoch schema")

    pos = HEADER_LEN
    seen: set[str] = set()
    parsed: dict[str, int] = {}
    for expected_name in g.field_order:
        if pos >= len(body):
            raise CodecError("truncated TLV field tag")
        tag = body[pos]
        pos += 1
        name = g.tag_to_name.get(tag)
        if name is None:
            raise CodecError(f"unknown wire tag 0x{tag:02x}")
        if name != expected_name or name in seen:
            raise CodecError("wire field order violation or duplicate tag")
        fmt = FIELD_SPECS[name]
        sz = struct.calcsize(fmt)
        if pos + sz > len(body):
            raise CodecError(f"truncated value for field {name}")
        (val,) = struct.unpack(fmt, body[pos : pos + sz])
        pos += sz
        seen.add(name)
        parsed[name] = val

    if pos != len(body):
        raise CodecError("trailing unconsumed bytes rejected (strict_eof)")
    order = M2MOrder(**parsed)
    order.validate()
    return order, nonce


def run_demo() -> dict[str, object]:
    key = bytes.fromhex("57494d505f433243504f5f44454d4f5f4b45595f32303236")
    order = M2MOrder(order_id=42001, symbol_id=7, qty=100, price_cents=123456, side=0, flags=1)
    nonce = b"\x01\x02\x03\x04\x05\x06\x07\x08"

    epochs = [1, 2, 3]
    grammars = {e: derive_epoch_grammar(key, e) for e in epochs}
    frames = {e: encode_order(key, e, order, nonce) for e in epochs}

    # Check intra-epoch round-trip
    intra_ok = sum(1 for e in epochs if decode_order(key, e, frames[e])[0] == order)
    # Check cross-epoch rejection (all 6 off-diagonal pairs)
    cross_rejected = 0
    for e_enc in epochs:
        for e_dec in epochs:
            if e_enc == e_dec:
                continue
            try:
                decode_order(key, e_dec, frames[e_enc])
            except CodecError:
                cross_rejected += 1
    # Check JSON injection, tamper, trailing bytes, truncation
    json_payload = json.dumps(order.__dict__).encode("utf-8")
    tampered = bytearray(frames[1])
    tampered[HEADER_LEN + 2] ^= 0x01
    extra_rejects = {}
    for label, bad in [
        ("json_injection", json_payload),
        ("bit_flip_tamper", bytes(tampered)),
        ("trailing_byte", frames[1] + b"\x00"),
        ("truncated", frames[1][:-4]),
    ]:
        try:
            decode_order(key, 1, bad)
            extra_rejects[label] = False
        except CodecError:
            extra_rejects[label] = True

    # Quick micro-benchmark (encode + decode)
    iters = 5_000
    t0 = time.perf_counter()
    for _ in range(iters):
        f = encode_order(key, 1, order, nonce)
        decode_order(key, 1, f)
    dt = time.perf_counter() - t0

    return {
        "prototype_warning": "Research prototype only — NOT peer-reviewed production cryptography",
        "frame_bytes": len(frames[1]),
        "json_bytes": len(json_payload),
        "epoch_field_orders": {f"E{e}": list(grammars[e].field_order) for e in epochs},
        "epoch_wire_tags": {
            f"E{e}": {k: f"0x{v:02x}" for k, v in grammars[e].name_to_tag.items()}
            for e in epochs
        },
        "unique_field_orders": len({grammars[e].field_order for e in epochs}),
        "intra_epoch_roundtrip": f"{intra_ok}/{len(epochs)}",
        "cross_epoch_rejected": f"{cross_rejected}/{len(epochs) * (len(epochs) - 1)}",
        "attack_rejections": extra_rejects,
        "roundtrip_iters": iters,
        "roundtrip_us_per_op": round(dt * 1e6 / iters, 2),
        "roundtrip_ops_per_sec": round(iters / dt, 1),
    }


if __name__ == "__main__":
    print(json.dumps(run_demo(), indent=2))
