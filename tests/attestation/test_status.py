from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from hypothesis import given
from hypothesis import strategies as st

from spare.attestation.status import (
    GOOGLE_STATUS_URL,
    StatusList,
    StatusListClient,
    StatusListError,
    normalize_key,
    serial_key,
)
from spare.config import Network, Settings, ValidatorConfig

from .helpers import FIXTURES, NOW

SAMPLE = FIXTURES / "status_sample.json"


def _sample() -> StatusList:
    return StatusList.parse(SAMPLE.read_bytes(), fetched_at=NOW, source="fixture")


def test_parse_sample_normalises_keys_and_skips_malformed_entries() -> None:
    status = _sample()
    assert set(status.entries) == {"2c8cdddfd5e03bfc", "6681152659205225093", "c8966fcb2fbe32a2",
                                   "8350192447815228107", "abcdef0123"}
    assert status.entries["c8966fcb2fbe32a2"].status == "SUSPENDED"
    assert status.entries["c8966fcb2fbe32a2"].expires == "2027-01-31"


def test_lookup_uses_hex_never_decimal() -> None:
    status = _sample()
    assert status.is_revoked(0x6681152659205225093)
    assert not status.is_revoked(6681152659205225093)  # the decimal reading of a hex key
    assert status.is_revoked("00002C8CDDDFD5E03BFC")
    assert status.is_revoked(0xC8966FCB2FBE32A2)  # SUSPENDED counts as revoked
    assert status.is_revoked("abcdef0123")  # unknown status fails closed
    assert not status.is_revoked("zz")
    assert status.revoked_among([1, 0x2C8CDDDFD5E03BFC, "2c8cdddfd5e03bfc", "abcdef0123"]) == (
        "2c8cdddfd5e03bfc", "abcdef0123")


def test_serial_key_and_normalize() -> None:
    assert serial_key(0x00FF) == "ff" and serial_key(0) == "0"
    assert normalize_key("000") == "0" and normalize_key(" 0A ") == "a" and normalize_key("") is None
    with pytest.raises(ValueError):
        serial_key(-1)


@given(st.integers(min_value=0, max_value=2**160))
def test_serial_key_roundtrip(serial: int) -> None:
    key = serial_key(serial)
    assert normalize_key("00" + key.upper()) == key and int(key, 16) == serial


def test_staleness() -> None:
    status = _sample()
    assert not status.is_stale(timedelta(hours=72), NOW + timedelta(hours=71))
    assert status.is_stale(timedelta(hours=72), NOW + timedelta(hours=73))
    disabled = StatusList.disabled_list(now=NOW)
    assert disabled.disabled and not disabled.is_stale(timedelta(seconds=1), NOW + timedelta(days=365))
    with pytest.raises(ValueError):
        status.is_stale(timedelta(hours=1), NOW.replace(tzinfo=None))


@pytest.mark.parametrize("payload", [b"not json", b"[]", b'{"entries": []}', b"\xff\xfe"])
def test_parse_rejects_bad_documents(payload: bytes) -> None:
    with pytest.raises(StatusListError):
        StatusList.parse(payload, fetched_at=NOW, source="x")


def _transport(status_code: int, body: bytes) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == GOOGLE_STATUS_URL
        return httpx.Response(status_code, content=body)

    return httpx.MockTransport(handler)


async def test_fetch_over_https_with_mock_transport() -> None:
    client = StatusListClient(transport=_transport(200, SAMPLE.read_bytes()))
    assert client.current is None
    status = await client.fetch()
    assert status.is_revoked("2c8cdddfd5e03bfc") and client.current is status
    assert status.source == GOOGLE_STATUS_URL and not status.disabled


async def test_refresh_keeps_last_good_copy() -> None:
    good = StatusListClient(transport=_transport(200, SAMPLE.read_bytes()))
    first = await good.fetch()
    good._transport = _transport(503, b"")  # the next refresh fails
    assert await good.refresh() is first
    with pytest.raises(StatusListError, match="503"):
        await good.fetch()
    broken = StatusListClient(transport=_transport(200, b"garbage"))
    assert await broken.refresh() is None


async def test_fetch_transport_error() -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down", request=request)

    with pytest.raises(StatusListError, match="fetch failed"):
        await StatusListClient(transport=httpx.MockTransport(boom)).fetch()


async def test_file_url(tmp_path: Path) -> None:
    path = tmp_path / "status copy.json"
    path.write_bytes(SAMPLE.read_bytes())
    status = await StatusListClient(path.as_uri()).fetch()
    assert status.is_revoked("8350192447815228107")
    with pytest.raises(StatusListError, match="cannot read"):
        await StatusListClient((tmp_path / "missing.json").as_uri()).fetch()


async def test_none_only_on_dev_networks() -> None:
    with pytest.raises(StatusListError, match="mock/local"):
        StatusListClient("none")
    dev = Settings(network=Network.MOCK, validator=ValidatorConfig(status_list="none"))
    status = await StatusListClient.from_settings(dev).fetch()
    assert status.disabled and not status.entries
    prod = Settings.model_construct(network=Network.FINNEY, validator=ValidatorConfig(status_list="none"))
    with pytest.raises(StatusListError):
        StatusListClient.from_settings(prod)


@pytest.mark.parametrize("source", ["http://android.googleapis.com/attestation/status", "ftp://x/y", "status.json"])
def test_unsupported_sources(source: str) -> None:
    with pytest.raises(StatusListError, match="scheme"):
        StatusListClient(source)
