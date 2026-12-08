"""Tolerant DER reader (and a minimal DER writer) for Android key attestation records.

Real devices emit AuthorizationList tags out of order and non-DER BOOLEANs (any non-zero byte for TRUE).
Strict schema decoders reject those, so Spare parses the attestation extension with this small TLV reader
instead. It is tolerant exactly where Google's own verifier is tolerant and strict everywhere else:

* tags in the high-tag-number form (``[704]`` is ``BF 85 40``) are supported;
* lengths may use the long form with up to four length octets; the indefinite form is refused;
* input size, nesting depth and the total number of elements are capped, so a hostile certificate cannot
  make a validator allocate or recurse without bound.

The whole input is parsed eagerly into an immutable :class:`Tlv` tree. Primitive values are decoded with the
``as_*`` helpers, which check the universal tag before decoding.

The writer half (``encode_*``) is used by the simulation CA to build structurally real records.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import IntEnum

MAX_INPUT_BYTES = 64 * 1024
MAX_DEPTH = 16
MAX_ELEMENTS = 4096
MAX_TAG_OCTETS = 4  # high-tag-number form: at most 4 continuation octets (tag numbers < 2**28)
MAX_LENGTH_OCTETS = 4
MAX_INTEGER_OCTETS = 32


class DerError(ValueError):
    """Malformed, truncated or oversized DER input."""


class TagClass(IntEnum):
    UNIVERSAL = 0
    APPLICATION = 1
    CONTEXT = 2
    PRIVATE = 3


class UniversalTag(IntEnum):
    BOOLEAN = 1
    INTEGER = 2
    OCTET_STRING = 4
    NULL = 5
    ENUMERATED = 10
    UTF8_STRING = 12
    SEQUENCE = 16
    SET = 17


@dataclass(frozen=True)
class Tlv:
    """One parsed element. ``children`` is filled for constructed elements only."""

    tag_class: TagClass
    constructed: bool
    tag: int
    value: bytes
    raw: bytes
    children: tuple[Tlv, ...] = field(default=())

    def is_universal(self, tag: UniversalTag) -> bool:
        return self.tag_class == TagClass.UNIVERSAL and self.tag == tag

    def is_context(self, tag: int) -> bool:
        return self.tag_class == TagClass.CONTEXT and self.tag == tag


@dataclass
class _Budget:
    elements_left: int


def parse(data: bytes, *, max_size: int = MAX_INPUT_BYTES, max_depth: int = MAX_DEPTH,
          max_elements: int = MAX_ELEMENTS) -> Tlv:
    """Parse exactly one top-level element spanning all of ``data``.

    Raises :class:`DerError` for malformed input, trailing bytes, or when a cap is exceeded.
    """
    if len(data) > max_size:
        raise DerError(f"input of {len(data)} bytes exceeds the {max_size} byte cap")
    budget = _Budget(elements_left=max_elements)
    element, end = _read(bytes(data), 0, len(data), depth=0, max_depth=max_depth, budget=budget)
    if end != len(data):
        raise DerError("trailing bytes after the top-level element")
    return element


def _read_tag(buf: bytes, pos: int, limit: int) -> tuple[TagClass, bool, int, int]:
    if pos >= limit:
        raise DerError("truncated: missing tag")
    first = buf[pos]
    pos += 1
    tag_class = TagClass(first >> 6)
    constructed = bool(first & 0x20)
    tag = first & 0x1F
    if tag != 0x1F:
        return tag_class, constructed, tag, pos
    tag = 0
    for octet_index in range(MAX_TAG_OCTETS + 1):
        if octet_index == MAX_TAG_OCTETS:
            raise DerError("tag number too large")
        if pos >= limit:
            raise DerError("truncated: high tag number")
        octet = buf[pos]
        pos += 1
        if octet_index == 0 and octet == 0x80:
            raise DerError("high tag number has a leading zero group")
        tag = (tag << 7) | (octet & 0x7F)
        if not octet & 0x80:
            break
    return tag_class, constructed, tag, pos


def _read_length(buf: bytes, pos: int, limit: int) -> tuple[int, int]:
    if pos >= limit:
        raise DerError("truncated: missing length")
    first = buf[pos]
    pos += 1
    if not first & 0x80:
        return first, pos
    count = first & 0x7F
    if count == 0:
        raise DerError("indefinite length is not allowed")
    if count > MAX_LENGTH_OCTETS:
        raise DerError("length field too long")
    if pos + count > limit:
        raise DerError("truncated: long-form length")
    return int.from_bytes(buf[pos:pos + count], "big"), pos + count


def _read(buf: bytes, pos: int, limit: int, *, depth: int, max_depth: int, budget: _Budget) -> tuple[Tlv, int]:
    if depth > max_depth:
        raise DerError(f"nesting deeper than {max_depth}")
    budget.elements_left -= 1
    if budget.elements_left < 0:
        raise DerError("too many elements")
    start = pos
    tag_class, constructed, tag, pos = _read_tag(buf, pos, limit)
    length, pos = _read_length(buf, pos, limit)
    end = pos + length
    if end > limit:
        raise DerError("length exceeds the enclosing element")
    children: list[Tlv] = []
    if constructed:
        child_pos = pos
        while child_pos < end:
            child, child_pos = _read(buf, child_pos, end, depth=depth + 1, max_depth=max_depth, budget=budget)
            children.append(child)
    return Tlv(tag_class, constructed, tag, buf[pos:end], buf[start:end], tuple(children)), end


# ---------------------------------------------------------------------------------------------- decoders


def expect_universal(element: Tlv, tag: UniversalTag) -> Tlv:
    """Return ``element`` if it is the universal ``tag``, else raise :class:`DerError`."""
    if not element.is_universal(tag):
        raise DerError(f"expected {tag.name}, got class {element.tag_class.name} tag {element.tag}")
    return element


def as_int(element: Tlv) -> int:
    """Decode an INTEGER or ENUMERATED (two's complement, big endian)."""
    if element.tag_class != TagClass.UNIVERSAL or element.tag not in (UniversalTag.INTEGER, UniversalTag.ENUMERATED):
        raise DerError(f"expected INTEGER or ENUMERATED, got class {element.tag_class.name} tag {element.tag}")
    if element.constructed:
        raise DerError("INTEGER must be primitive")
    if not element.value:
        raise DerError("empty INTEGER")
    if len(element.value) > MAX_INTEGER_OCTETS:
        raise DerError("INTEGER too large")
    return int.from_bytes(element.value, "big", signed=True)


def as_octets(element: Tlv) -> bytes:
    """Decode a primitive OCTET STRING."""
    expect_universal(element, UniversalTag.OCTET_STRING)
    if element.constructed:
        raise DerError("constructed OCTET STRING is not allowed")
    return element.value


def as_bool(element: Tlv) -> tuple[bool, bool]:
    """Decode a BOOLEAN. Returns ``(value, strict)``; ``strict`` is False for a non-DER TRUE such as 0x01."""
    expect_universal(element, UniversalTag.BOOLEAN)
    if element.constructed or len(element.value) != 1:
        raise DerError("BOOLEAN must be one primitive octet")
    octet = element.value[0]
    return octet != 0, octet in (0x00, 0xFF)


def as_null(element: Tlv) -> None:
    """Check that ``element`` is a NULL."""
    expect_universal(element, UniversalTag.NULL)
    if element.value:
        raise DerError("NULL must be empty")


def as_sequence(element: Tlv) -> tuple[Tlv, ...]:
    """Children of a SEQUENCE."""
    expect_universal(element, UniversalTag.SEQUENCE)
    if not element.constructed:
        raise DerError("SEQUENCE must be constructed")
    return element.children


def as_set(element: Tlv) -> tuple[Tlv, ...]:
    """Children of a SET (order is not checked)."""
    expect_universal(element, UniversalTag.SET)
    if not element.constructed:
        raise DerError("SET must be constructed")
    return element.children


def as_int_set(element: Tlv) -> frozenset[int]:
    """A ``SET OF INTEGER``."""
    return frozenset(as_int(child) for child in as_set(element))


def explicit_inner(element: Tlv) -> Tlv:
    """The single inner element of an ``[n] EXPLICIT`` wrapper."""
    if not element.constructed or len(element.children) != 1:
        raise DerError(f"[{element.tag}] EXPLICIT must wrap exactly one element")
    return element.children[0]


# ---------------------------------------------------------------------------------------------- encoders


def encode_length(length: int) -> bytes:
    """DER length octets."""
    if length < 0x80:
        return bytes([length])
    body = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def encode_tag(tag_class: TagClass, constructed: bool, tag: int) -> bytes:
    """Identifier octets, using the high-tag-number form for tags >= 31."""
    lead = (tag_class << 6) | (0x20 if constructed else 0)
    if tag < 0x1F:
        return bytes([lead | tag])
    groups: list[int] = []
    remaining = tag
    while True:
        groups.insert(0, remaining & 0x7F)
        remaining >>= 7
        if not remaining:
            break
    return bytes([lead | 0x1F]) + bytes([g | 0x80 for g in groups[:-1]] + [groups[-1]])


def encode_tlv(tag_class: TagClass, constructed: bool, tag: int, value: bytes) -> bytes:
    return encode_tag(tag_class, constructed, tag) + encode_length(len(value)) + value


def encode_int(value: int, *, enumerated: bool = False) -> bytes:
    """Minimal two's-complement INTEGER (or ENUMERATED)."""
    size = (value.bit_length() + 8) // 8 or 1
    tag = UniversalTag.ENUMERATED if enumerated else UniversalTag.INTEGER
    return encode_tlv(TagClass.UNIVERSAL, False, tag, value.to_bytes(size, "big", signed=True))


def encode_octets(value: bytes) -> bytes:
    return encode_tlv(TagClass.UNIVERSAL, False, UniversalTag.OCTET_STRING, value)


def encode_bool(value: bool) -> bytes:
    return encode_tlv(TagClass.UNIVERSAL, False, UniversalTag.BOOLEAN, b"\xff" if value else b"\x00")


def encode_null() -> bytes:
    return encode_tlv(TagClass.UNIVERSAL, False, UniversalTag.NULL, b"")


def encode_sequence(items: Iterable[bytes]) -> bytes:
    return encode_tlv(TagClass.UNIVERSAL, True, UniversalTag.SEQUENCE, b"".join(items))


def encode_set(items: Iterable[bytes]) -> bytes:
    """``SET OF`` with DER ordering (encodings sorted)."""
    return encode_tlv(TagClass.UNIVERSAL, True, UniversalTag.SET, b"".join(sorted(items)))


def encode_explicit(tag: int, inner: bytes) -> bytes:
    """``[tag] EXPLICIT inner`` (context-specific, constructed)."""
    return encode_tlv(TagClass.CONTEXT, True, tag, inner)
