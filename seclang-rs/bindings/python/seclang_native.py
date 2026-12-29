# SPDX-License-Identifier: MIT OR Apache-2.0
"""Zero-dependency ctypes Python bridge to the compiled `seclang-rs` native `cdylib`.

Provides drop-in native Rust DNS query validation (with panic-safe `catch_unwind`
and paired `seclang_free_buf`) from any existing Python application — no `maturin` needed.
"""

from __future__ import annotations

import ctypes
from pathlib import Path


class _SecBuf(ctypes.Structure):
    _fields_ = [
        ("ptr", ctypes.c_void_p),
        ("len", ctypes.c_size_t),
        ("cap", ctypes.c_size_t),
    ]


class SeclangNativeError(ValueError):
    pass


class SeclangNative:
    def __init__(self, lib_path: str | Path):
        self._lib = ctypes.CDLL(str(lib_path))
        self._lib.seclang_dns_validate_query.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_int64,
            ctypes.POINTER(_SecBuf),
        ]
        self._lib.seclang_dns_validate_query.restype = ctypes.c_int32
        self._lib.seclang_free_buf.argtypes = [_SecBuf]
        self._lib.seclang_free_buf.restype = None

    def validate_dns_query(self, raw: bytes, *, expand_budget: int = 4096) -> str:
        if not isinstance(raw, bytes):
            raise TypeError("immutable `bytes` required (bytearray rejected for aliasing safety)")
        out = _SecBuf(None, 0, 0)
        rc = self._lib.seclang_dns_validate_query(raw, len(raw), expand_budget, ctypes.byref(out))
        if rc != 0:
            raise SeclangNativeError(f"rejected by native seclang (rc={rc})")
        try:
            return ctypes.string_at(out.ptr, out.len).decode("ascii")
        finally:
            self._lib.seclang_free_buf(out)
