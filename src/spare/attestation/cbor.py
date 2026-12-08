"""Minimal CBOR (RFC 8949) codec for the RKP provisioning-info extension (OID 1.3.6.1.4.1.11129.2.1.30).

Only what that extension uses is supported: unsigned and negative integers, byte and text strings, arrays,
maps, ``false``/``true``/``null``, definite lengths only. Size, depth and element counts are capped.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

MAX_INPUT_BYTES = 4096
MAX_DEPTH = 8
MAX_ELEMENTS = 512

_SIMPLE = {20: False, 21: True, 22: None}


class CborError(ValueError):
    """Malformed, unsupported or oversized CBOR."""


@dataclass
class _Cursor:
    data: bytes
    pos: int
    elements_left: int

    def take(self, count: int) -> bytes:
        if self.pos + count > len(self.data):
            raise CborError("truncated")
        chunk = self.data[self.pos:self.pos + count]
        self.pos += count
        return chunk


def decode(data: bytes) -> Any:
    """Decode exactly one CBOR item spanning all of ``data``."""
    if len(data) > MAX_INPUT_BYTES:
        raise CborError(f"input of {len(data)} bytes exceeds the {MAX_INPUT_BYTES} byte cap")
    cursor = _Cursor(bytes(data), 0, MAX_ELEMENTS)
    item = _decode_item(cursor, 0)
    if cursor.pos != len(cursor.data):
        raise CborError("trailing bytes")
    return item


def _argument(cursor: _Cursor, info: int) -> int:
    if info < 24:
        return info
    if info in (24, 25, 26, 27):
        return int.from_bytes(cursor.take(1 << (info - 24)), "big")
    raise CborError(f"unsupported additional info {info} (indefinite lengths are not allowed)")


def _decode_item(cursor: _Cursor, depth: int) -> Any:
    if depth > MAX_DEPTH:
        raise CborError("nesting too deep")
    cursor.elements_left -= 1
    if cursor.elements_left < 0:
        raise CborError("too many elements")
    initial = cursor.take(1)[0]
    major, info = initial >> 5, initial & 0x1F
    if major == 7:
        if info not in _SIMPLE:
            raise CborError(f"unsupported simple value {info}")
        return _SIMPLE[info]
    arg = _argument(cursor, info)
    if major == 0:
        return arg
    if major == 1:
        return -1 - arg
    if major in (2, 3):
        raw = cursor.take(arg)
        if major == 2:
            return raw
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CborError("invalid UTF-8 text string") from exc
    if arg > MAX_ELEMENTS:
        raise CborError("container too large")
    if major == 4:
        return [_decode_item(cursor, depth + 1) for _ in range(arg)]
    if major == 5:
        result: dict[Any, Any] = {}
        for _ in range(arg):
            key = _decode_item(cursor, depth + 1)
            if isinstance(key, (list, dict)):
                raise CborError("map keys must be scalars")
            if key in result:
                raise CborError(f"duplicate map key {key!r}")
            result[key] = _decode_item(cursor, depth + 1)
        return result
    raise CborError(f"unsupported major type {major}")


def _head(major: int, arg: int) -> bytes:
    if arg < 24:
        return bytes([(major << 5) | arg])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if arg < 1 << (8 * size):
            return bytes([(major << 5) | info]) + arg.to_bytes(size, "big")
    raise CborError("integer too large for CBOR")


def encode(value: Any) -> bytes:
    """Encode ints, bytes, str, bool, None, lists and dicts (dict order is kept as given)."""
    if value is None or isinstance(value, bool):
        return bytes([0xE0 | {False: 20, True: 21, None: 22}[value]])
    if isinstance(value, int):
        return _head(0, value) if value >= 0 else _head(1, -1 - value)
    if isinstance(value, bytes):
        return _head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _head(3, len(raw)) + raw
    if isinstance(value, list):
        return _head(4, len(value)) + b"".join(encode(item) for item in value)
    if isinstance(value, dict):
        return _head(5, len(value)) + b"".join(encode(k) + encode(v) for k, v in value.items())
    raise CborError(f"cannot encode {type(value).__name__}")
