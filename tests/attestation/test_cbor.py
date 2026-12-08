from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from spare.attestation import cbor
from spare.attestation.cbor import CborError

_scalars = st.one_of(st.none(), st.booleans(), st.integers(min_value=-(2**63), max_value=2**64 - 1),
                     st.binary(max_size=20), st.text(max_size=20))
_values = st.recursive(_scalars, lambda c: st.one_of(
    st.lists(c, max_size=4),
    st.dictionaries(st.one_of(st.integers(min_value=-100, max_value=100), st.text(max_size=5)), c, max_size=4)),
    max_leaves=20)


@settings(max_examples=300, deadline=None)
@given(_values)
def test_roundtrip(value: object) -> None:
    assert cbor.decode(cbor.encode(value)) == value


@settings(max_examples=500, deadline=None)
@given(st.binary(max_size=200))
def test_fuzz_only_cbor_errors(data: bytes) -> None:
    try:
        cbor.decode(data)
    except CborError:
        pass


def test_real_pixel_provisioning_info_shape() -> None:
    assert cbor.decode(bytes.fromhex("a1011829")) == {1: 41}


@pytest.mark.parametrize("data", [
    b"\x9f\x01\xff",  # indefinite array
    b"\xa2\x01\x01\x01\x02",  # duplicate key
    b"\xa1\x81\x01\x01",  # array as map key
    b"\xf8\x20",  # unsupported simple value
    b"\xc1\x01",  # tag (major 6)
    b"\x01\x02",  # trailing bytes
    b"\x63ab",  # truncated text
    b"\x62\xff\xfe",  # invalid UTF-8
    b"\x9a\xff\xff\xff\xff",  # oversized container
])
def test_rejects(data: bytes) -> None:
    with pytest.raises(CborError):
        cbor.decode(data)


def test_caps() -> None:
    deep: object = 1
    for _ in range(cbor.MAX_DEPTH + 2):
        deep = [deep]
    with pytest.raises(CborError, match="deep"):
        cbor.decode(cbor.encode(deep))
    with pytest.raises(CborError, match="cap"):
        cbor.decode(cbor.encode(b"x" * cbor.MAX_INPUT_BYTES))
    with pytest.raises(CborError):
        cbor.encode(1.5)
    with pytest.raises(CborError):
        cbor.encode(2**64)
