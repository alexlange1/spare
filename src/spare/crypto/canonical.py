"""Canonical JSON for everything Spare signs or hashes.

Keys sorted, separators ``,`` and ``:``, UTF-8, no floats. For integers, strings, booleans, null, lists
and objects with ASCII keys this is byte-identical to RFC 8785 (JCS). Floats are rejected because they
are the classic source of cross-implementation drift.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from pydantic import BaseModel


class CanonicalError(ValueError):
    """Raised for values that cannot be serialised canonically (floats, non-string keys, ...)."""


def _check(value: Any, path: str = "$") -> None:
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return
    if isinstance(value, int):
        if abs(value) > 2**63 - 1:
            raise CanonicalError(f"{path}: integer out of range")
        return
    if isinstance(value, float):
        raise CanonicalError(f"{path}: floats are not allowed in signed objects")
    if isinstance(value, (list, tuple)):
        for i, item in enumerate(value):
            _check(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalError(f"{path}: object keys must be strings")
            _check(item, f"{path}.{key}")
        return
    raise CanonicalError(f"{path}: unsupported type {type(value).__name__}")


def to_plain(value: Any) -> Any:
    """Turn pydantic models into plain JSON values (enums become their values)."""
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    return value


def dumps(value: Any) -> bytes:
    """Canonical JSON bytes of ``value`` (a pydantic model or plain JSON value)."""
    plain = to_plain(value)
    _check(plain)
    return json.dumps(plain, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_canonical(value: Any) -> str:
    """SHA-256 hex of the canonical encoding."""
    return sha256_hex(dumps(value))
