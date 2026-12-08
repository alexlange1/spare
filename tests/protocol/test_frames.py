"""Hub binary live-screen frames (``SPF1`` header)."""

from __future__ import annotations

import struct

import pytest
from hypothesis import given
from hypothesis import strategies as st

from spare.protocol.hub import FRAME_MAGIC, decode_frame, encode_frame

LEASE_ID = "ls_0123456789abcdef01234567"
lease_ids = st.text(alphabet="0123456789abcdef", min_size=24, max_size=24).map(lambda h: "ls_" + h)


@given(lease_ids, st.integers(min_value=0, max_value=2**64 - 1), st.binary(max_size=2048))
def test_property_roundtrip(lease_id: str, t_ms: int, jpeg: bytes) -> None:
    frame = encode_frame(lease_id, t_ms, jpeg)
    assert frame.startswith(FRAME_MAGIC)
    assert len(frame) == 4 + 27 + 8 + len(jpeg)
    assert decode_frame(frame) == (lease_id, t_ms, jpeg)


def test_layout() -> None:
    frame = encode_frame(LEASE_ID, 258, b"\xff\xd8")
    assert frame == b"SPF1" + LEASE_ID.encode() + struct.pack(">Q", 258) + b"\xff\xd8"


def test_empty_payload_roundtrips() -> None:
    assert decode_frame(encode_frame(LEASE_ID, 0, b"")) == (LEASE_ID, 0, b"")


@pytest.mark.parametrize("lease_id", ["ls_short", LEASE_ID + "0", ""])
def test_encode_rejects_bad_lease_ids(lease_id: str) -> None:
    with pytest.raises(ValueError):
        encode_frame(lease_id, 1, b"x")


def test_encode_rejects_out_of_range_time() -> None:
    with pytest.raises(ValueError):
        encode_frame(LEASE_ID, -1, b"x")
    with pytest.raises(ValueError):
        encode_frame(LEASE_ID, 2**64, b"x")


@pytest.mark.parametrize(
    "data",
    [b"", b"SPF1", b"SPF2" + LEASE_ID.encode() + bytes(8), (b"SPF1" + LEASE_ID.encode() + bytes(8))[:-1]],
)
def test_decode_rejects_malformed(data: bytes) -> None:
    with pytest.raises(ValueError):
        decode_frame(data)


def test_decode_rejects_non_ascii_lease_id() -> None:
    with pytest.raises(ValueError):
        decode_frame(b"SPF1" + b"\xff" * 27 + bytes(8))
