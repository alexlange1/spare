"""Input rules shared by every chain implementation."""

from __future__ import annotations

import math

import pytest
from hypothesis import given
from hypothesis import strategies as st

from spare.chain import (
    MAX_COMMITMENT_BYTES,
    SUDO_PARAMETERS,
    axon_endpoint,
    check_commitment_data,
    check_service_url,
    check_weights,
    normalize_block_hash,
)
from spare.chain.fake import _SUDO_SETTERS, quantize_weights


def test_commitment_payload_rules() -> None:
    assert check_commitment_data("sp1|42|" + "ab" * 32) == b"sp1|42|" + b"ab" * 32
    assert len(check_commitment_data("x" * MAX_COMMITMENT_BYTES)) == MAX_COMMITMENT_BYTES
    for bad in ("", "x" * (MAX_COMMITMENT_BYTES + 1), "café", "line\nbreak"):
        with pytest.raises(ValueError):
            check_commitment_data(bad)


@given(st.text(alphabet=st.characters(min_codepoint=32, max_codepoint=126), min_size=1, max_size=128))
def test_any_printable_ascii_up_to_128_bytes_is_accepted(data: str) -> None:
    assert check_commitment_data(data).decode("ascii") == data


@pytest.mark.parametrize(
    ("ip", "port", "expected"),
    [("10.1.2.3", 8730, "10.1.2.3:8730"), ("2001:db8::1", 443, "[2001:db8::1]:443")],
)
def test_axon_endpoint_renders_like_the_metagraph(ip: str, port: int, expected: str) -> None:
    assert axon_endpoint(ip, port) == expected


@pytest.mark.parametrize(("ip", "port"), [("::", 80), ("not-an-ip", 80), ("1.2.3.4", 0), ("1.2.3.4", 70000)])
def test_axon_endpoint_rejects_bad_input(ip: str, port: int) -> None:
    with pytest.raises(ValueError):
        axon_endpoint(ip, port)


def test_service_url_rules() -> None:
    check_service_url("https://gateway.spare.test/.well-known/services")
    for bad in ("ftp://x.test", "http://", "https://x.test/" + "a" * 260):
        with pytest.raises(ValueError):
            check_service_url(bad)


def test_block_hash_normalisation() -> None:
    raw = "0x" + "AB" * 32
    assert normalize_block_hash(raw) == "ab" * 32
    with pytest.raises(ValueError):
        normalize_block_hash("0x1234")


def test_weight_vector_rules() -> None:
    check_weights({0: 0.0, 3: 1.5})
    for bad in ({}, {1: 0.0}, {1: -0.1}, {1: math.nan}, {1: math.inf}, {70000: 1.0}, {-1: 1.0}):
        with pytest.raises(ValueError):
            check_weights(bad)


@given(
    st.dictionaries(st.integers(0, 255), st.floats(0, 1e6, allow_nan=False), min_size=1).filter(
        lambda w: max(w.values()) > 0
    )
)
def test_quantised_weights_max_upscale_to_u16(weights: dict[int, float]) -> None:
    check_weights(weights)
    quantized = quantize_weights(weights)
    assert max(quantized.values()) == 65535
    assert all(0 < v <= 65535 for v in quantized.values())
    top = max(weights.values())
    for uid, value in quantized.items():
        assert value == round(weights[uid] / top * 65535)
    assert set(quantized) == {uid for uid, w in weights.items() if round(w / top * 65535) > 0}


def test_fake_supports_every_sudo_parameter() -> None:
    assert set(_SUDO_SETTERS) == SUDO_PARAMETERS
