from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from hypothesis import given
from hypothesis import strategies as st

from spare.attestation.status import (
    GOOGLE_STATUS_URL,
    REFUSED,
    StatusList,
    StatusListClient,
    StatusListError,
    StatusListRefused,
    normalize_key,
    serial_key,
)
from spare.config import Network, Settings

from .helpers import FIXTURES, NOW

SAMPLE = FIXTURES / "status_sample.json"


def _sample() -> StatusList:
    return StatusList.parse(SAMPLE.read_bytes(), fetched_at=NOW, source="fixture")


def test_parse_sample_normalises_keys() -> None:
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


MALFORMED_ENTRIES = {"not-hex": {"status": "REVOKED"}, "1234abcd": "REVOKED", "deadbeef": {"reason": "UNSPECIFIED"}}


def _document(valid: int, malformed: dict[str, object]) -> bytes:
    entries: dict[str, object] = {format(0xA000 + i, "x"): {"status": "REVOKED"} for i in range(valid)}
    return json.dumps({"entries": {**entries, **malformed}}).encode()


def test_a_few_malformed_entries_are_skipped() -> None:
    status = StatusList.parse(_document(297, MALFORMED_ENTRIES), fetched_at=NOW, source="x")  # 3 of 300 = 1 %
    assert len(status.entries) == 297 and status.is_revoked("a000") and not status.is_revoked("1234abcd")


@pytest.mark.parametrize(("valid", "malformed"), [(0, MALFORMED_ENTRIES), (296, MALFORMED_ENTRIES),
                                                  (5, {"deadbeef": {"status": 1}})])
def test_a_format_change_is_refused_not_read_as_a_short_list(valid: int, malformed: dict[str, object]) -> None:
    with pytest.raises(StatusListError, match="malformed"):
        StatusList.parse(_document(valid, malformed), fetched_at=NOW, source="x")


async def test_refresh_keeps_the_last_good_copy_on_a_format_change() -> None:
    client = StatusListClient(transport=_transport(200, SAMPLE.read_bytes()))
    first = await client.fetch()
    client._transport = _transport(200, _document(0, MALFORMED_ENTRIES))
    assert await client.refresh() is first and first.is_revoked("2c8cdddfd5e03bfc")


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


async def test_a_file_copy_is_as_old_as_the_file(tmp_path: Path) -> None:
    path = tmp_path / "status.json"
    path.write_bytes(SAMPLE.read_bytes())
    ten_days_ago = (datetime.now(UTC) - timedelta(days=10)).timestamp()
    os.utime(path, (ten_days_ago, ten_days_ago))
    status = await StatusListClient(path.as_uri()).fetch()
    assert status.fetched_at == datetime.fromtimestamp(ten_days_ago, UTC)
    assert status.is_stale(timedelta(hours=72))  # a copy nobody updates stops new admissions


async def test_none_only_on_dev_networks() -> None:
    with pytest.raises(StatusListError, match="mock/local"):
        StatusListClient("none")
    dev = Settings(network=Network.MOCK, status_list="none")
    status = await StatusListClient.from_settings(dev).fetch()
    assert status.disabled and not status.entries
    prod = Settings.model_construct(network=Network.FINNEY, status_list="none")
    with pytest.raises(StatusListError):
        StatusListClient.from_settings(prod)


@pytest.mark.parametrize("source", ["http://android.googleapis.com/attestation/status", "ftp://x/y", "status.json"])
def test_unsupported_sources(source: str) -> None:
    with pytest.raises(StatusListError, match="scheme"):
        StatusListClient(source)


# ---------------------------------------------------------------------------------------------- refused sizes


async def test_an_empty_or_shrunken_list_never_replaces_the_good_copy() -> None:
    """INC-DT-11: a well-formed but empty (or sharply shrunken) document would switch revocation off for an hour."""
    refused = {reason: REFUSED.value(reason=reason) for reason in ("empty", "shrunk")}
    client = StatusListClient(transport=_transport(200, _document(2000, {})))
    good = await client.fetch()
    for body in (b'{"entries": {}}', _document(900, {})):
        client._transport = _transport(200, body)
        assert await client.refresh() is good and client.current is good
        with pytest.raises(StatusListRefused):
            await client.fetch()
    assert good.is_revoked(format(0xA000 + 1999, "x")) and len(good.entries) == 2000
    assert REFUSED.value(reason="empty") == refused["empty"] + 2
    assert REFUSED.value(reason="shrunk") == refused["shrunk"] + 2
    client._transport = _transport(200, _document(1990, {}))  # a few entries expired: that is normal
    refreshed = await client.refresh()
    assert refreshed is not None and len(refreshed.entries) == 1990


async def test_an_empty_first_list_is_refused_but_none_stays_empty(tmp_path: Path) -> None:
    path = tmp_path / "status.json"
    path.write_text('{"entries": {}}')
    client = StatusListClient(path.as_uri())
    assert await client.refresh() is None
    with pytest.raises(StatusListRefused, match="no entries"):
        await client.fetch()
    dev = await StatusListClient.from_settings(Settings(network=Network.MOCK, status_list="none")).fetch()
    assert dev.disabled and not dev.entries
