"""Durable miner-host state (docs/ARCHITECTURE.md §14): open leases, the outbox and device-set commits.

One SQLite file in WAL mode, written through one :mod:`aiosqlite` connection (one writer per process). Every
write is an idempotent upsert on a natural key, so replaying an operation after a crash changes nothing:

* ``leases``: one row per lease the host has started and not yet handed over completely (``state`` is
  ``open`` while the phone session runs, ``ended`` once the host ended it but the gateway has not yet
  acknowledged the ``LeaseEnded``), with the ``t_ms`` of its last receipt, so a restarted host ticks on time. The
  row is deleted when the lease has ended and its outbox is empty.
* ``outbox``: ``LeaseReady``, ``ReceiptPush`` and ``LeaseEnded`` messages in creation order, keyed by
  ``(lease_id, kind, seq)``. The row id goes out as the message's ``outbox_id``, and a row is deleted only once the
  gateway acknowledged it with ``Ack`` (see :mod:`spare.miner.hub_client`).
* ``device_set_commits``: the ``sd1`` commitment written for each attestation period, so a restarted host does
  not commit twice.
* ``phone_identities``: the ``device_pub`` first enrolled per pinned phone (an adb phone, keyed by the SHA-256 of
  its serial, never the serial), so after a restart an app answering on the agent's socket name is not enrolled in
  its place (DT-9). Forgotten only when the operator re-enrolls the phone.

Schema 2 added ``leases.last_t_ms`` and ``phone_identities``: a schema 1 file is migrated on open in one transaction
(its leases count their start as their last receipt), and a file of a newer schema is refused.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

import aiosqlite

log = logging.getLogger(__name__)

SCHEMA_VERSION = 2

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS leases (
    lease_id TEXT PRIMARY KEY,
    device_pub TEXT NOT NULL,
    gateway_nonce TEXT NOT NULL,
    expires_ms INTEGER NOT NULL,
    boot_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('open', 'ended')),
    last_seq INTEGER NOT NULL,
    served_ms INTEGER NOT NULL,
    end_reason TEXT,
    started_ms INTEGER NOT NULL,
    last_t_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    lease_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    seq INTEGER NOT NULL,
    payload TEXT NOT NULL,
    UNIQUE (lease_id, kind, seq)
);
CREATE INDEX IF NOT EXISTS outbox_lease ON outbox (lease_id);
CREATE TABLE IF NOT EXISTS device_set_commits (
    attest_period INTEGER PRIMARY KEY,
    payload TEXT NOT NULL,
    block INTEGER
);
CREATE TABLE IF NOT EXISTS phone_identities (
    pin_key TEXT PRIMARY KEY,
    device_pub TEXT NOT NULL,
    pinned_ms INTEGER NOT NULL
);
"""

# Schema 1 -> 2: the t_ms of each lease's last receipt (a schema 1 lease counts its start as its last receipt).
# phone_identities is new; _SCHEMA creates it.
_MIGRATE_1_TO_2 = """
BEGIN IMMEDIATE;
ALTER TABLE leases ADD COLUMN last_t_ms INTEGER NOT NULL DEFAULT 0;
UPDATE leases SET last_t_ms = started_ms;
UPDATE meta SET value = '2' WHERE key = 'schema_version';
COMMIT;
"""

_LEASE_COLUMNS = ("lease_id, device_pub, gateway_nonce, expires_ms, boot_id, state, last_seq, served_ms, end_reason, "
                  "started_ms, last_t_ms")


class StoreError(RuntimeError):
    """The state file is unusable (wrong schema version, closed store)."""


class LeaseState(StrEnum):
    OPEN = "open"
    ENDED = "ended"


class OutboxKind(StrEnum):
    LEASE_READY = "lease_ready"
    RECEIPT = "receipt"
    LEASE_ENDED = "lease_ended"


@dataclass(frozen=True)
class LeaseRow:
    """A persisted lease. ``expires_ms`` is on the gateway clock; ``boot_id`` is the phone boot it started on;
    ``last_t_ms`` is the (phone clock) ``t_ms`` of its last recorded receipt, START or TICK."""

    lease_id: str
    device_pub: str
    gateway_nonce: str
    expires_ms: int
    boot_id: str
    state: LeaseState
    last_seq: int
    served_ms: int
    end_reason: str | None
    started_ms: int
    last_t_ms: int


@dataclass(frozen=True)
class OutboxEntry:
    """One buffered host -> gateway message (``payload`` is its JSON text)."""

    id: int
    lease_id: str
    kind: OutboxKind
    seq: int
    payload: str


class MinerStore:
    """Async SQLite store. Use ``async with MinerStore(path) as store`` or :meth:`open` / :meth:`close`."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._db: aiosqlite.Connection | None = None
        self._lock = asyncio.Lock()

    @property
    def path(self) -> Path:
        return self._path

    async def open(self) -> None:
        """Open (and create or migrate) the database. Idempotent."""
        if self._db is not None:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        db = await aiosqlite.connect(self._path)
        try:
            await db.execute("PRAGMA journal_mode=WAL")
            await db.execute("PRAGMA synchronous=NORMAL")
            await db.execute("PRAGMA foreign_keys=ON")
            await db.executescript(_SCHEMA)
            await self._check_version(db)
            await db.commit()
        except BaseException:
            await db.close()
            raise
        self._db = db
        log.info("miner state opened", extra={"event": "store_opened"})

    @staticmethod
    async def _check_version(db: aiosqlite.Connection) -> None:
        async with db.execute("SELECT value FROM meta WHERE key = 'schema_version'") as cur:
            row = await cur.fetchone()
        if row is None:
            await db.execute("INSERT INTO meta (key, value) VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
        elif row[0] == "1":
            await db.executescript(_MIGRATE_1_TO_2)
            log.info("miner state migrated to schema %d", SCHEMA_VERSION, extra={"event": "store_migrated"})
        elif int(row[0]) != SCHEMA_VERSION:
            raise StoreError(f"state schema version {row[0]} is not supported (expected {SCHEMA_VERSION})")

    async def close(self) -> None:
        """Close the database. Idempotent."""
        db, self._db = self._db, None
        if db is not None:
            await db.close()

    async def __aenter__(self) -> MinerStore:
        await self.open()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    def _conn(self) -> aiosqlite.Connection:
        if self._db is None:
            raise StoreError("the miner store is not open")
        return self._db

    # ------------------------------------------------------------------ leases

    async def start_lease(self, lease: LeaseRow, ready_payload: str) -> None:
        """Record a started lease together with its ``LeaseReady`` message (one transaction)."""
        async with self._lock:
            db = self._conn()
            await db.execute(
                f"INSERT INTO leases ({_LEASE_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "  # noqa: S608
                "ON CONFLICT (lease_id) DO NOTHING",
                (lease.lease_id, lease.device_pub, lease.gateway_nonce, lease.expires_ms, lease.boot_id,
                 lease.state.value, lease.last_seq, lease.served_ms, lease.end_reason, lease.started_ms,
                 lease.last_t_ms),
            )
            await self._enqueue(db, lease.lease_id, OutboxKind.LEASE_READY, 0, ready_payload)
            await db.commit()

    async def record_receipt(self, lease_id: str, seq: int, served_ms: int, t_ms: int, payload: str) -> None:
        """Advance a lease's progress (``t_ms``: the receipt's own time) and buffer its ``ReceiptPush`` (one
        transaction)."""
        async with self._lock:
            db = self._conn()
            await db.execute(
                "UPDATE leases SET last_seq = MAX(last_seq, ?), served_ms = MAX(served_ms, ?), "
                "last_t_ms = MAX(last_t_ms, ?) WHERE lease_id = ?",
                (seq, served_ms, t_ms, lease_id),
            )
            await self._enqueue(db, lease_id, OutboxKind.RECEIPT, seq, payload)
            await db.commit()

    async def end_lease(self, lease_id: str, reason: str, last_seq: int, served_ms: int, payload: str) -> None:
        """Mark a lease ended and buffer its ``LeaseEnded`` (one transaction)."""
        async with self._lock:
            db = self._conn()
            await db.execute(
                "UPDATE leases SET state = 'ended', end_reason = ?, last_seq = MAX(last_seq, ?), "
                "served_ms = MAX(served_ms, ?) WHERE lease_id = ?",
                (reason, last_seq, served_ms, lease_id),
            )
            await self._enqueue(db, lease_id, OutboxKind.LEASE_ENDED, last_seq, payload)
            await db.commit()

    async def set_expiry(self, lease_id: str, expires_ms: int) -> None:
        async with self._lock:
            db = self._conn()
            await db.execute("UPDATE leases SET expires_ms = ? WHERE lease_id = ?", (expires_ms, lease_id))
            await db.commit()

    async def forget_lease(self, lease_id: str) -> None:
        """Drop a lease and everything buffered for it (the gateway no longer knows it)."""
        async with self._lock:
            db = self._conn()
            await db.execute("DELETE FROM outbox WHERE lease_id = ?", (lease_id,))
            await db.execute("DELETE FROM leases WHERE lease_id = ?", (lease_id,))
            await db.commit()

    async def leases(self, state: LeaseState | None = None) -> list[LeaseRow]:
        """Persisted leases, oldest first (optionally only those in ``state``)."""
        query = f"SELECT {_LEASE_COLUMNS} FROM leases"  # noqa: S608
        params: tuple[str, ...] = ()
        if state is not None:
            query += " WHERE state = ?"
            params = (state.value,)
        async with self._conn().execute(query + " ORDER BY started_ms, lease_id", params) as cur:
            rows = await cur.fetchall()
        return [_lease_row(row) for row in rows]

    async def lease(self, lease_id: str) -> LeaseRow | None:
        async with self._conn().execute(f"SELECT {_LEASE_COLUMNS} FROM leases WHERE lease_id = ?",  # noqa: S608
                                        (lease_id,)) as cur:
            row = await cur.fetchone()
        return None if row is None else _lease_row(row)

    # ------------------------------------------------------------------ outbox

    @staticmethod
    async def _enqueue(db: aiosqlite.Connection, lease_id: str, kind: OutboxKind, seq: int, payload: str) -> None:
        await db.execute(
            "INSERT INTO outbox (lease_id, kind, seq, payload) VALUES (?, ?, ?, ?) "
            "ON CONFLICT (lease_id, kind, seq) DO NOTHING",
            (lease_id, kind.value, seq, payload),
        )

    async def pending(self, *, after_id: int = 0, limit: int = 256) -> list[OutboxEntry]:
        """Buffered messages with ``id > after_id`` in creation order."""
        async with self._conn().execute(
            "SELECT id, lease_id, kind, seq, payload FROM outbox WHERE id > ? ORDER BY id LIMIT ?", (after_id, limit)
        ) as cur:
            rows = await cur.fetchall()
        return [OutboxEntry(int(r[0]), str(r[1]), OutboxKind(r[2]), int(r[3]), str(r[4])) for r in rows]

    async def outbox_size(self) -> int:
        async with self._conn().execute("SELECT COUNT(*) FROM outbox") as cur:
            row = await cur.fetchone()
        return int(row[0]) if row else 0

    async def ack(self, ids: Sequence[int]) -> list[str]:
        """Delete acknowledged messages; returns the ended leases that are now fully handed over (and deleted)."""
        if not ids:
            return []
        async with self._lock:
            db = self._conn()
            await db.executemany("DELETE FROM outbox WHERE id = ?", [(i,) for i in ids])
            async with db.execute(
                "SELECT lease_id FROM leases WHERE state = 'ended' "
                "AND NOT EXISTS (SELECT 1 FROM outbox WHERE outbox.lease_id = leases.lease_id)"
            ) as cur:
                done = [str(r[0]) for r in await cur.fetchall()]
            await db.executemany("DELETE FROM leases WHERE lease_id = ?", [(lid,) for lid in done])
            await db.commit()
        return done

    async def drop_outbox(self, lease_ids: Iterable[str]) -> None:
        """Delete buffered messages of these leases (and the leases themselves if they have ended)."""
        ids = list(lease_ids)
        if not ids:
            return
        async with self._lock:
            db = self._conn()
            await db.executemany("DELETE FROM outbox WHERE lease_id = ?", [(i,) for i in ids])
            await db.executemany("DELETE FROM leases WHERE lease_id = ? AND state = 'ended'", [(i,) for i in ids])
            await db.commit()

    # ------------------------------------------------------------------ device-set commitments

    async def record_commit(self, attest_period: int, payload: str, block: int | None) -> None:
        async with self._lock:
            db = self._conn()
            await db.execute(
                "INSERT INTO device_set_commits (attest_period, payload, block) VALUES (?, ?, ?) "
                "ON CONFLICT (attest_period) DO UPDATE SET payload = excluded.payload, block = excluded.block",
                (attest_period, payload, block),
            )
            await db.commit()

    async def commit_for(self, attest_period: int) -> tuple[str, int | None] | None:
        async with self._conn().execute(
            "SELECT payload, block FROM device_set_commits WHERE attest_period = ?", (attest_period,)
        ) as cur:
            row = await cur.fetchone()
        return None if row is None else (str(row[0]), None if row[1] is None else int(row[1]))

    # ------------------------------------------------------------------ identity pins

    async def pinned_identity(self, pin_key: str) -> str | None:
        """The ``device_pub`` pinned for a phone (``pin_key``: SHA-256 hex of its serial), if any."""
        async with self._conn().execute(
            "SELECT device_pub FROM phone_identities WHERE pin_key = ?", (pin_key,)
        ) as cur:
            row = await cur.fetchone()
        return None if row is None else str(row[0])

    async def pin_identity(self, pin_key: str, device_pub: str, pinned_ms: int) -> None:
        """Pin a phone's first enrolled identity (a phone already pinned keeps its pin)."""
        async with self._lock:
            db = self._conn()
            await db.execute(
                "INSERT INTO phone_identities (pin_key, device_pub, pinned_ms) VALUES (?, ?, ?) "
                "ON CONFLICT (pin_key) DO NOTHING", (pin_key, device_pub, pinned_ms))
            await db.commit()

    async def forget_identity(self, pin_key: str) -> bool:
        """Drop a phone's pin (the operator re-enrolls it); True if there was one."""
        async with self._lock:
            db = self._conn()
            cursor = await db.execute("DELETE FROM phone_identities WHERE pin_key = ?", (pin_key,))
            await db.commit()
            return cursor.rowcount > 0


def _lease_row(row: Any) -> LeaseRow:
    return LeaseRow(
        lease_id=str(row[0]), device_pub=str(row[1]), gateway_nonce=str(row[2]), expires_ms=int(row[3]),
        boot_id=str(row[4]), state=LeaseState(row[5]), last_seq=int(row[6]), served_ms=int(row[7]),
        end_reason=None if row[8] is None else str(row[8]), started_ms=int(row[9]), last_t_ms=int(row[10]),
    )
