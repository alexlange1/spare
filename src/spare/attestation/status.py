"""Google's attestation certificate status list (revocation), docs/ARCHITECTURE.md §6 rule 3.

``GET https://android.googleapis.com/attestation/status`` returns
``{"entries": {"<serial>": {"status": "REVOKED"|"SUSPENDED", "reason"?, "expires"?, "comment"?}}}``.
Keys are X.509 certificate serial numbers as **lower-case hex without leading zeros** (keys that look like
decimal numbers are still hex). SUSPENDED is treated as REVOKED, as in Google's own verifier; an unknown
status value is treated as revoked too (fail closed).

Sources: ``https://...`` (async httpx), ``file:///path`` (a saved copy, as fresh as the file's modification time)
and ``none`` (dev networks only: an empty list that never goes stale). :class:`StatusListClient` keeps the last
good copy when a refresh fails; callers decide staleness with :meth:`StatusList.is_stale`. Every rail fails closed:
a copy nobody updates goes stale, a document with more than :data:`MAX_SKIPPED_SHARE` malformed entries (a
format change on Google's side) is refused rather than read as a short list, and so is a well-formed document with
no entries or with fewer than :data:`MIN_KEPT_SHARE` of the last good copy's (Google only adds entries, and a
revoked certificate is listed until it expires), each counted in ``spare_status_list_refused_total{reason}``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import MappingProxyType
from urllib.parse import unquote, urlparse

import httpx

from ..config import Settings
from ..obs import METRICS

logger = logging.getLogger(__name__)

GOOGLE_STATUS_URL = "https://android.googleapis.com/attestation/status"
DISABLED_SOURCE = "none"
MAX_STATUS_BYTES = 16 * 1024 * 1024
MAX_SKIPPED_SHARE = 0.01  # share of malformed entries tolerated in one document
MIN_KEPT_SHARE = 0.5  # a new document must keep at least this share of the last good copy's entries
DEFAULT_TIMEOUT_S = 20.0
_HEX = re.compile(r"^[0-9a-f]+$")

REFUSED = METRICS.counter("spare_status_list_refused_total",
                          "Well-formed status lists refused for their size (empty, shrunk).", ("reason",))


class StatusListError(RuntimeError):
    """The status list could not be fetched or parsed."""


class StatusListRefused(StatusListError):
    """A well-formed status list that cannot be right (no entries, or far fewer than the last good copy)."""


def serial_key(serial_number: int) -> str:
    """Status-list key of a certificate serial number: lower-case hex, no leading zeros (``0`` for zero)."""
    if serial_number < 0:
        raise ValueError("certificate serial numbers are non-negative")
    return format(serial_number, "x")


def normalize_key(key: str) -> str | None:
    """Normalise a status-list key (lower case, leading zeros stripped). None if it is not hex."""
    text = key.strip().lower()
    if not text or not _HEX.match(text):
        return None
    return text.lstrip("0") or "0"


@dataclass(frozen=True)
class StatusEntry:
    """One listed certificate. Every listed entry counts as revoked, whatever its ``status``."""

    status: str
    reason: str | None = None
    expires: str | None = None
    comment: str | None = None


@dataclass(frozen=True)
class StatusList:
    """A parsed snapshot of the status list."""

    entries: Mapping[str, StatusEntry]
    fetched_at: datetime
    source: str
    disabled: bool = False

    @classmethod
    def parse(cls, payload: bytes, *, fetched_at: datetime, source: str) -> StatusList:
        """Parse the JSON document. A few malformed keys or entries (up to :data:`MAX_SKIPPED_SHARE`) are skipped
        with a warning; more than that raises :class:`StatusListError`."""
        if len(payload) > MAX_STATUS_BYTES:
            raise StatusListError("status list too large")
        try:
            document = json.loads(payload)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise StatusListError(f"status list is not JSON: {exc}") from exc
        raw_entries = document.get("entries") if isinstance(document, dict) else None
        if not isinstance(raw_entries, dict):
            raise StatusListError("status list has no 'entries' object")
        entries: dict[str, StatusEntry] = {}
        skipped = 0
        for raw_key, raw_entry in raw_entries.items():
            key = normalize_key(raw_key) if isinstance(raw_key, str) else None
            if key is None or not isinstance(raw_entry, dict) or not isinstance(raw_entry.get("status"), str):
                skipped += 1
                continue
            status = raw_entry["status"].upper()
            if status not in ("REVOKED", "SUSPENDED"):
                logger.warning("status list entry with unknown status %r treated as revoked", status)
            entries[key] = StatusEntry(status=status, reason=_opt_str(raw_entry.get("reason")),
                                       expires=_opt_str(raw_entry.get("expires")),
                                       comment=_opt_str(raw_entry.get("comment")))
        if skipped > MAX_SKIPPED_SHARE * len(raw_entries):
            raise StatusListError(f"status list: {skipped} of {len(raw_entries)} entries are malformed")
        if skipped:
            logger.warning("status list: skipped %d malformed entries", skipped)
        return cls(MappingProxyType(entries), _aware(fetched_at), source)

    @classmethod
    def disabled_list(cls, *, now: datetime | None = None) -> StatusList:
        """An empty list for dev networks (``status_list = "none"``). It never goes stale."""
        return cls(MappingProxyType({}), _aware(now or datetime.now(UTC)), DISABLED_SOURCE, disabled=True)

    def is_revoked(self, serial: str | int) -> bool:
        """True if the certificate serial (an int, or a hex string in any case/padding) is listed."""
        key = serial_key(serial) if isinstance(serial, int) else normalize_key(serial)
        return key is not None and key in self.entries

    def revoked_among(self, serials: Iterable[str | int]) -> tuple[str, ...]:
        """The listed serials among ``serials`` (normalised keys, in input order)."""
        hits: list[str] = []
        for serial in serials:
            key = serial_key(serial) if isinstance(serial, int) else normalize_key(serial)
            if key is not None and key in self.entries and key not in hits:
                hits.append(key)
        return tuple(hits)

    def age(self, now: datetime | None = None) -> timedelta:
        return _aware(now or datetime.now(UTC)) - self.fetched_at

    def is_stale(self, max_age: timedelta, now: datetime | None = None) -> bool:
        """True if this snapshot is older than ``max_age`` (a disabled list is never stale)."""
        return not self.disabled and self.age(now) > max_age


def _opt_str(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _aware(moment: datetime) -> datetime:
    if moment.tzinfo is None:
        raise ValueError("datetimes must be timezone aware")
    return moment


class StatusListClient:
    """Fetches the status list from ``source`` and keeps the last good copy.

    ``source`` is an ``https://`` URL, a ``file://`` URL, or ``none`` (only with ``allow_disabled``).
    """

    def __init__(self, source: str = GOOGLE_STATUS_URL, *, allow_disabled: bool = False,
                 transport: httpx.AsyncBaseTransport | None = None, timeout_s: float = DEFAULT_TIMEOUT_S) -> None:
        scheme = urlparse(source).scheme
        if source == DISABLED_SOURCE:
            if not allow_disabled:
                raise StatusListError("status_list 'none' is only allowed on mock/local networks")
        elif scheme not in ("https", "file"):
            raise StatusListError(f"unsupported status list source scheme {scheme!r}")
        self._source = source
        self._transport = transport
        self._timeout_s = timeout_s
        self._current: StatusList | None = None

    @classmethod
    def from_settings(cls, settings: Settings, *,
                      transport: httpx.AsyncBaseTransport | None = None) -> StatusListClient:
        """Client for ``settings.status_list`` (``none`` accepted only on dev networks)."""
        return cls(settings.status_list, allow_disabled=settings.is_dev_network, transport=transport)

    @property
    def current(self) -> StatusList | None:
        """The last good snapshot, or None before the first successful fetch."""
        return self._current

    async def fetch(self) -> StatusList:
        """Fetch and parse the list now. Raises :class:`StatusListError` (:class:`StatusListRefused` for a document
        with no entries or fewer than :data:`MIN_KEPT_SHARE` of the last good copy's); the last good copy is
        unchanged. A ``file:`` copy counts as fetched when the file was last modified."""
        if self._source == DISABLED_SOURCE:
            snapshot = StatusList.disabled_list(now=datetime.now(UTC))
        else:
            if self._source.startswith("file:"):
                payload, modified = await self._read_file()
                snapshot = StatusList.parse(payload, fetched_at=modified, source=self._source)
            else:
                snapshot = StatusList.parse(await self._download(), fetched_at=datetime.now(UTC), source=self._source)
            self._check_size(snapshot)
        self._current = snapshot
        logger.info("attestation status list loaded: %d entries from %s", len(snapshot.entries), self._source)
        return snapshot

    def _check_size(self, snapshot: StatusList) -> None:
        last = self._current
        if not snapshot.entries:
            reason, detail = "empty", "no entries"
        elif last is not None and len(snapshot.entries) < MIN_KEPT_SHARE * len(last.entries):
            reason, detail = "shrunk", f"{len(snapshot.entries)} entries after {len(last.entries)}"
        else:
            return
        REFUSED.inc(reason=reason)
        raise StatusListRefused(f"status list refused: {detail}")

    async def refresh(self) -> StatusList | None:
        """Try to fetch; on failure log and keep the last good copy. Returns the current snapshot."""
        try:
            return await self.fetch()
        except StatusListError as exc:
            level = logging.ERROR if isinstance(exc, StatusListRefused) else logging.WARNING
            logger.log(level, "attestation status list refresh failed, keeping last good copy: %s", exc)
            return self._current

    async def _download(self) -> bytes:
        try:
            async with httpx.AsyncClient(transport=self._transport, timeout=self._timeout_s,
                                         follow_redirects=False) as client:
                async with client.stream("GET", self._source, headers={"Accept": "application/json"}) as response:
                    if response.status_code != 200:
                        raise StatusListError(f"status list HTTP {response.status_code}")
                    chunks: list[bytes] = []
                    size = 0
                    async for chunk in response.aiter_bytes():
                        size += len(chunk)
                        if size > MAX_STATUS_BYTES:
                            raise StatusListError("status list too large")
                        chunks.append(chunk)
                    return b"".join(chunks)
        except httpx.HTTPError as exc:
            raise StatusListError(f"status list fetch failed: {exc}") from exc

    async def _read_file(self) -> tuple[bytes, datetime]:
        """The file's bytes and its modification time."""
        path = Path(unquote(urlparse(self._source).path))

        def read() -> tuple[bytes, datetime]:
            stat = path.stat()
            if stat.st_size > MAX_STATUS_BYTES:
                raise StatusListError("status list too large")
            return path.read_bytes(), datetime.fromtimestamp(stat.st_mtime, UTC)

        try:
            return await asyncio.to_thread(read)
        except OSError as exc:
            raise StatusListError(f"cannot read status list file: {exc}") from exc
