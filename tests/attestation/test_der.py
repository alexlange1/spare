from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from spare.attestation import der
from spare.attestation.der import DerError, TagClass, UniversalTag


def test_high_tag_number_form_matches_real_rootoftrust_encoding() -> None:
    encoded = der.encode_explicit(704, der.encode_null())
    assert encoded[:3] == bytes.fromhex("bf8540")
    element = der.parse(encoded)
    assert element.tag_class is TagClass.CONTEXT and element.tag == 704 and element.constructed
    der.as_null(der.explicit_inner(element))


def test_long_form_length_and_children() -> None:
    payload = der.encode_octets(b"x" * 300)
    seq = der.parse(der.encode_sequence([payload, der.encode_int(-129)]))
    octets, number = der.as_sequence(seq)
    assert der.as_octets(octets) == b"x" * 300
    assert der.as_int(number) == -129


@pytest.mark.parametrize(("raw", "value", "strict"), [(b"\xff", True, True), (b"\x00", False, True),
                                                      (b"\x01", True, False), (b"\x7f", True, False)])
def test_boolean_tolerates_non_der_true(raw: bytes, value: bool, strict: bool) -> None:
    element = der.parse(bytes([0x01, 0x01]) + raw)
    assert der.as_bool(element) == (value, strict)


@pytest.mark.parametrize("data", [
    b"",  # empty
    b"\x30",  # missing length
    b"\x30\x80\x00\x00",  # indefinite length
    b"\x04\x05abc",  # length overflow
    b"\x04\x85\x00\x00\x00\x00\x01a",  # 5 length octets
    b"\x1f",  # truncated high tag
    b"\x1f\x80\x01\x00",  # leading zero group in high tag
    b"\x1f\xff\xff\xff\xff\x01\x00",  # tag number too large
    b"\x05\x00\x05\x00",  # trailing bytes
    b"\x30\x03\x02\x01",  # child overflows parent
])
def test_malformed_input_raises_der_error(data: bytes) -> None:
    with pytest.raises(DerError):
        der.parse(data)


def test_size_depth_and_element_caps() -> None:
    with pytest.raises(DerError, match="cap"):
        der.parse(der.encode_octets(b"a" * 100), max_size=50)
    nested = der.encode_null()
    for _ in range(der.MAX_DEPTH + 1):
        nested = der.encode_sequence([nested])
    with pytest.raises(DerError, match="nesting"):
        der.parse(nested)
    many = der.encode_sequence([der.encode_null()] * 20)
    with pytest.raises(DerError, match="too many"):
        der.parse(many, max_elements=10)
    der.parse(many, max_elements=21)


def test_decoders_check_types() -> None:
    null = der.parse(der.encode_null())
    with pytest.raises(DerError):
        der.as_int(null)
    with pytest.raises(DerError):
        der.as_octets(null)
    with pytest.raises(DerError):
        der.as_sequence(null)
    with pytest.raises(DerError):
        der.as_int(der.parse(b"\x02\x00"))  # empty INTEGER
    with pytest.raises(DerError):
        der.as_int(der.parse(b"\x02\x21" + b"\x01" * 33))  # oversized INTEGER
    with pytest.raises(DerError):
        der.as_null(der.parse(b"\x05\x01\x00"))
    with pytest.raises(DerError):
        der.explicit_inner(der.parse(der.encode_explicit(1, der.encode_null() + der.encode_null())))
    assert der.as_int_set(der.parse(der.encode_set([der.encode_int(3), der.encode_int(2)]))) == {2, 3}
    assert der.parse(der.encode_int(10, enumerated=True)).is_universal(UniversalTag.ENUMERATED)


@settings(max_examples=600, deadline=None)
@given(st.binary(max_size=300))
def test_fuzz_random_bytes_only_raise_der_error(data: bytes) -> None:
    try:
        element = der.parse(data)
    except DerError:
        return
    assert element.raw == data


@settings(max_examples=300, deadline=None)
@given(st.binary(min_size=1, max_size=200), st.integers(min_value=0, max_value=199))
def test_fuzz_mutated_valid_records(seed_bytes: bytes, position: int) -> None:
    valid = der.encode_sequence([der.encode_explicit(704, der.encode_octets(seed_bytes)), der.encode_int(400)])
    mutated = bytearray(valid)
    mutated[position % len(mutated)] ^= seed_bytes[0] or 0x55
    try:
        der.parse(bytes(mutated))
    except DerError:
        pass


_leaf = st.one_of(
    st.integers(min_value=-(2**120), max_value=2**120).map(der.encode_int),
    st.binary(max_size=40).map(der.encode_octets),
    st.booleans().map(der.encode_bool),
    st.just(der.encode_null()),
)
_tree = st.recursive(
    _leaf,
    lambda children: st.one_of(
        st.lists(children, max_size=5).map(der.encode_sequence),
        st.lists(children, max_size=5).map(der.encode_set),
        st.tuples(st.integers(min_value=0, max_value=5000), children).map(lambda t: der.encode_explicit(*t)),
    ),
    max_leaves=25,
)


@settings(max_examples=300, deadline=None)
@given(_tree)
def test_roundtrip_of_encoded_trees(encoded: bytes) -> None:
    element = der.parse(encoded)
    assert element.raw == encoded

    def reencode(node: der.Tlv) -> bytes:
        body = b"".join(reencode(c) for c in node.children) if node.constructed else node.value
        return der.encode_tlv(node.tag_class, node.constructed, node.tag, body)

    assert reencode(element) == encoded


@given(st.integers(min_value=-(2**200), max_value=2**200))
def test_integer_roundtrip(value: int) -> None:
    encoded = der.encode_int(value)
    if len(encoded) - 2 > der.MAX_INTEGER_OCTETS:
        with pytest.raises(DerError):
            der.as_int(der.parse(encoded))
    else:
        assert der.as_int(der.parse(encoded)) == value
