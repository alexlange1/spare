"""Gateway persistence: SQLite in WAL mode through aiosqlite, one connection, one writer (ARCHITECTURE §14).

Every table has a natural key and every write is an idempotent upsert or an ``INSERT ... ON CONFLICT DO
NOTHING``, so replaying a step after a crash never double-counts. Money lives in the append-only
``balance_entries`` table (credits and charges) plus ``reservations``; balances are always recomputed from
them, never kept in counters.

All statements run under one lock on one connection: :meth:`Database.transaction` gives a ``BEGIN
IMMEDIATE`` transaction, :meth:`Database.read` a consistent read outside any open transaction.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import sqlite3
from collections.abc import AsyncIterator, Iterable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

import aiosqlite

log = logging.getLogger(__name__)

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS accounts (
    account_id TEXT PRIMARY KEY,
    renter_ref TEXT NOT NULL UNIQUE,
    created_ms INTEGER NOT NULL,
    frozen INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS api_keys (
    key_hash TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    created_ms INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS balance_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    rail TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('credit', 'charge')),
    amount_uusd INTEGER NOT NULL,
    ref TEXT NOT NULL,
    rail_ref TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    UNIQUE (kind, ref)
);
CREATE INDEX IF NOT EXISTS balance_entries_account ON balance_entries(account_id, rail);
CREATE TABLE IF NOT EXISTS topups (
    topup_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    rail TEXT NOT NULL,
    status TEXT NOT NULL,
    amount_uusd INTEGER NOT NULL,
    credited_uusd INTEGER NOT NULL DEFAULT 0,
    external_ref TEXT,
    checkout_url TEXT,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS topups_external ON topups(external_ref);
CREATE TABLE IF NOT EXISTS reservations (
    lease_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    rail TEXT NOT NULL,
    amount_uusd INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    released_ms INTEGER
);
CREATE INDEX IF NOT EXISTS reservations_open ON reservations(account_id, released_ms);
CREATE TABLE IF NOT EXISTS leases (
    lease_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    renter_ref TEXT NOT NULL,
    device_pub TEXT NOT NULL,
    miner_hotkey TEXT NOT NULL,
    identity_spki_hex TEXT NOT NULL,
    status TEXT NOT NULL,
    model TEXT NOT NULL,
    demand_class TEXT NOT NULL,
    country TEXT NOT NULL,
    screen_json TEXT NOT NULL,
    price_uusd_per_min INTEGER NOT NULL,
    reserved_uusd INTEGER NOT NULL,
    minutes_total INTEGER NOT NULL,
    gateway_nonce TEXT NOT NULL,
    rail TEXT NOT NULL,
    rail_ref TEXT NOT NULL,
    alloc TEXT NOT NULL,
    filter_model TEXT,
    filter_country TEXT,
    filter_android_min INTEGER,
    candidates_json TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    provision_ms INTEGER NOT NULL,
    started_ms INTEGER,
    expires_ms INTEGER,
    stop_ms INTEGER,
    ended_ms INTEGER,
    billed_ms INTEGER,
    cost_uusd INTEGER,
    end_reason TEXT
);
CREATE INDEX IF NOT EXISTS leases_account ON leases(account_id, status);
CREATE INDEX IF NOT EXISTS leases_status ON leases(status);
CREATE TABLE IF NOT EXISTS receipts (
    lease_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    receipt_json TEXT NOT NULL,
    PRIMARY KEY (lease_id, seq)
);
CREATE TABLE IF NOT EXISTS leaves (
    lease_id TEXT NOT NULL,
    adj_seq INTEGER NOT NULL,
    period INTEGER NOT NULL,
    leaf_json TEXT NOT NULL,
    receipt_count INTEGER NOT NULL,
    PRIMARY KEY (lease_id, adj_seq)
);
CREATE INDEX IF NOT EXISTS leaves_period ON leaves(period);
CREATE TABLE IF NOT EXISTS available_snapshots (
    period INTEGER PRIMARY KEY,
    device_pubs_json TEXT NOT NULL,
    taken_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS period_headers (
    period INTEGER PRIMARY KEY,
    header_hash TEXT NOT NULL,
    file_json TEXT NOT NULL,
    created_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS commitments (
    period INTEGER PRIMARY KEY,
    header_hash TEXT NOT NULL,
    block INTEGER,
    status TEXT NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS buyback_runs (
    last_period INTEGER PRIMARY KEY,
    first_period INTEGER NOT NULL,
    revenue_json TEXT NOT NULL,
    amount_uusd INTEGER NOT NULL,
    amount_rao INTEGER NOT NULL,
    tao_usd_uusd INTEGER NOT NULL,
    status TEXT NOT NULL,
    submit_block INTEGER NOT NULL,
    block INTEGER,
    extrinsic_index INTEGER,
    updated_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS buybacks (
    block INTEGER NOT NULL,
    idx INTEGER NOT NULL,
    amount_rao INTEGER NOT NULL,
    period INTEGER NOT NULL,
    run_last_period INTEGER NOT NULL,
    PRIMARY KEY (block, idx)
);
CREATE TABLE IF NOT EXISTS demand_events (
    period INTEGER NOT NULL,
    demand_class TEXT NOT NULL,
    renter TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('served', 'unmet')),
    PRIMARY KEY (period, demand_class, renter, kind)
);
CREATE TABLE IF NOT EXISTS gamma_links (
    hotkey TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    linked_ms INTEGER NOT NULL,
    spent_units INTEGER NOT NULL DEFAULT 0,
    spent_block INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS stripe_events (
    event_id TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    received_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS device_keepers (
    device_id TEXT PRIMARY KEY,
    device_pub TEXT NOT NULL,
    since_ms INTEGER NOT NULL
);
"""


class DatabaseError(RuntimeError):
    """The database could not be opened or is from an incompatible schema."""


@dataclass
class LeaseRecord:
    """One row of ``leases`` (the persisted state of a lease)."""

    lease_id: str
    account_id: str
    renter_ref: str
    device_pub: str
    miner_hotkey: str
    identity_spki_hex: str
    status: str
    model: str
    demand_class: str
    country: str
    screen_json: str
    price_uusd_per_min: int
    reserved_uusd: int
    minutes_total: int
    gateway_nonce: str
    rail: str
    rail_ref: str
    alloc: str
    filter_model: str | None
    filter_country: str | None
    filter_android_min: int | None
    candidates_json: str
    created_ms: int
    provision_ms: int
    started_ms: int | None = None
    expires_ms: int | None = None
    stop_ms: int | None = None
    ended_ms: int | None = None
    billed_ms: int | None = None
    cost_uusd: int | None = None
    end_reason: str | None = None


LEASE_COLUMNS = tuple(f.name for f in fields(LeaseRecord))


class Database:
    """The gateway's SQLite database (one connection, one lock)."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._conn: aiosqlite.Connection | None = None
        self._lock = asyncio.Lock()

    @property
    def path(self) -> Path:
        return self._path

    async def open(self) -> None:
        """Open (creating if needed) and migrate. Idempotent."""
        if self._conn is not None:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        conn = await aiosqlite.connect(self._path, isolation_level=None)
        conn.row_factory = aiosqlite.Row
        try:
            await conn.execute("PRAGMA journal_mode=WAL")
            await conn.execute("PRAGMA synchronous=NORMAL")
            await conn.execute("PRAGMA foreign_keys=ON")
            await conn.execute("PRAGMA busy_timeout=5000")
            await conn.executescript(SCHEMA)
            async with conn.execute("SELECT value FROM meta WHERE key='schema_version'") as cur:
                row = await cur.fetchone()
            if row is None:
                await conn.execute("INSERT INTO meta(key, value) VALUES('schema_version', ?)", (str(SCHEMA_VERSION),))
            elif int(row[0]) != SCHEMA_VERSION:
                raise DatabaseError(f"database schema {row[0]} is not {SCHEMA_VERSION}")
        except BaseException:
            await conn.close()
            raise
        self._conn = conn
        log.info("gateway database open", extra={"event": "db_open", "path": str(self._path)})

    async def close(self) -> None:
        conn, self._conn = self._conn, None
        if conn is not None:
            async with self._lock:
                await conn.close()

    def _require(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise DatabaseError("database is not open")
        return self._conn

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[Tx]:
        """``BEGIN IMMEDIATE`` ... ``COMMIT`` (``ROLLBACK`` on any error, cancellation included).

        Cancellation safety: aiosqlite queues a statement before the awaiting coroutine can be cancelled, so a
        ``BEGIN`` whose caller was cancelled still runs in the worker thread. It is undone by a queued
        ``ROLLBACK``; otherwise the connection would stay inside a transaction and every later ``BEGIN`` would
        fail with "cannot start a transaction within a transaction".
        """
        conn = self._require()
        async with self._lock:
            try:
                await conn.execute("BEGIN IMMEDIATE")
            except BaseException:
                with contextlib.suppress(sqlite3.Error):
                    await conn.execute("ROLLBACK")
                raise
            try:
                yield Tx(conn)
            except BaseException:
                await conn.execute("ROLLBACK")
                raise
            await conn.execute("COMMIT")

    @asynccontextmanager
    async def read(self) -> AsyncIterator[Tx]:
        """A consistent read (no other statement interleaves)."""
        conn = self._require()
        async with self._lock:
            yield Tx(conn)


class Tx:
    """Statements on the locked connection. Created only by :class:`Database`."""

    def __init__(self, conn: aiosqlite.Connection) -> None:
        self._conn = conn

    async def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        """Run one statement and return the number of changed rows."""
        async with self._conn.execute(sql, params) as cur:
            return cur.rowcount

    async def one(self, sql: str, params: Sequence[Any] = ()) -> aiosqlite.Row | None:
        async with self._conn.execute(sql, params) as cur:
            return await cur.fetchone()

    async def all(self, sql: str, params: Sequence[Any] = ()) -> list[aiosqlite.Row]:
        async with self._conn.execute(sql, params) as cur:
            return list(await cur.fetchall())

    async def scalar(self, sql: str, params: Sequence[Any] = (), default: Any = None) -> Any:
        row = await self.one(sql, params)
        return default if row is None or row[0] is None else row[0]

    # ------------------------------------------------------------------ meta

    async def get_meta(self, key: str) -> str | None:
        return await self.scalar("SELECT value FROM meta WHERE key=?", (key,))

    async def set_meta(self, key: str, value: str) -> None:
        await self.execute(
            "INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value))

    # ------------------------------------------------------------------ leases

    async def insert_lease(self, rec: LeaseRecord) -> None:
        cols = ", ".join(LEASE_COLUMNS)
        marks = ", ".join("?" for _ in LEASE_COLUMNS)
        await self.execute(f"INSERT INTO leases({cols}) VALUES({marks}) ON CONFLICT(lease_id) DO NOTHING",  # noqa: S608
                           [getattr(rec, c) for c in LEASE_COLUMNS])

    async def update_lease(self, lease_id: str, **changes: Any) -> None:
        bad = set(changes) - set(LEASE_COLUMNS)
        if bad:
            raise ValueError(f"unknown lease columns {sorted(bad)}")
        assignments = ", ".join(f"{name}=?" for name in changes)
        await self.execute(f"UPDATE leases SET {assignments} WHERE lease_id=?",  # noqa: S608
                           [*changes.values(), lease_id])

    async def lease(self, lease_id: str) -> LeaseRecord | None:
        row = await self.one("SELECT * FROM leases WHERE lease_id=?", (lease_id,))
        return _lease(row) if row is not None else None

    async def leases_with_status(self, statuses: Iterable[str]) -> list[LeaseRecord]:
        wanted = list(statuses)
        marks = ", ".join("?" for _ in wanted)
        rows = await self.all(f"SELECT * FROM leases WHERE status IN ({marks}) ORDER BY created_ms",  # noqa: S608
                              wanted)
        return [_lease(row) for row in rows]

    # ------------------------------------------------------------------ receipts and leaves

    async def insert_receipt(self, lease_id: str, seq: int, receipt_json: str) -> bool:
        """Store a receipt once per ``(lease_id, seq)``; returns False for a duplicate."""
        return await self.execute(
            "INSERT INTO receipts(lease_id, seq, receipt_json) VALUES(?, ?, ?) ON CONFLICT DO NOTHING",
            (lease_id, seq, receipt_json)) > 0

    async def receipts(self, lease_id: str) -> list[str]:
        rows = await self.all("SELECT receipt_json FROM receipts WHERE lease_id=? ORDER BY seq", (lease_id,))
        return [row[0] for row in rows]

    async def insert_leaf(self, lease_id: str, adj_seq: int, period: int, leaf_json: str, receipt_count: int) -> None:
        await self.execute(
            "INSERT INTO leaves(lease_id, adj_seq, period, leaf_json, receipt_count) VALUES(?, ?, ?, ?, ?) "
            "ON CONFLICT DO NOTHING", (lease_id, adj_seq, period, leaf_json, receipt_count))

    async def leaf(self, lease_id: str, adj_seq: int = 0) -> str | None:
        return await self.scalar("SELECT leaf_json FROM leaves WHERE lease_id=? AND adj_seq=?", (lease_id, adj_seq))

    async def leaves_in_period(self, period: int) -> list[str]:
        rows = await self.all("SELECT leaf_json FROM leaves WHERE period=? ORDER BY lease_id, adj_seq", (period,))
        return [row[0] for row in rows]

    # ------------------------------------------------------------------ device keepers

    async def put_device_keeper(self, device_id: str, device_pub: str, since_ms: int) -> bool:
        """Record the first phone admitted for ``device_id`` (an existing record is kept)."""
        return await self.execute(
            "INSERT INTO device_keepers(device_id, device_pub, since_ms) VALUES(?, ?, ?) ON CONFLICT DO NOTHING",
            (device_id, device_pub, since_ms)) > 0

    async def device_keepers(self) -> list[tuple[str, str, int]]:
        rows = await self.all("SELECT device_id, device_pub, since_ms FROM device_keepers")
        return [(str(r["device_id"]), str(r["device_pub"]), int(r["since_ms"])) for r in rows]

    # ------------------------------------------------------------------ ledger periods

    async def put_available(self, period: int, device_pubs: Sequence[str], taken_ms: int) -> bool:
        return await self.execute(
            "INSERT INTO available_snapshots(period, device_pubs_json, taken_ms) VALUES(?, ?, ?) "
            "ON CONFLICT DO NOTHING", (period, json.dumps(sorted(device_pubs)), taken_ms)) > 0

    async def available(self, period: int) -> list[str] | None:
        raw = await self.scalar("SELECT device_pubs_json FROM available_snapshots WHERE period=?", (period,))
        return None if raw is None else list(json.loads(raw))

    async def put_period(self, period: int, header_hash: str, file_json: str, created_ms: int) -> None:
        await self.execute(
            "INSERT INTO period_headers(period, header_hash, file_json, created_ms) VALUES(?, ?, ?, ?) "
            "ON CONFLICT DO NOTHING", (period, header_hash, file_json, created_ms))

    async def period_file(self, period: int) -> str | None:
        return await self.scalar("SELECT file_json FROM period_headers WHERE period=?", (period,))

    async def header_hash(self, period: int) -> str | None:
        return await self.scalar("SELECT header_hash FROM period_headers WHERE period=?", (period,))

    async def latest_period(self) -> int | None:
        return await self.scalar("SELECT MAX(period) FROM period_headers")

    async def set_commitment(self, period: int, header_hash: str, status: str, block: int | None, now_ms: int) -> None:
        await self.execute(
            "INSERT INTO commitments(period, header_hash, block, status, updated_ms) VALUES(?, ?, ?, ?, ?) "
            "ON CONFLICT(period) DO UPDATE SET header_hash=excluded.header_hash, block=excluded.block, "
            "status=excluded.status, updated_ms=excluded.updated_ms", (period, header_hash, block, status, now_ms))

    async def commitment(self, period: int) -> aiosqlite.Row | None:
        return await self.one("SELECT * FROM commitments WHERE period=?", (period,))

    async def uncommitted_periods(self) -> list[int]:
        rows = await self.all(
            "SELECT p.period FROM period_headers p LEFT JOIN commitments c ON c.period = p.period "
            "WHERE c.status IS NULL OR c.status != 'committed' ORDER BY p.period")
        return [row[0] for row in rows]

    # ------------------------------------------------------------------ demand

    async def add_demand(self, period: int, demand_class: str, renter: str, kind: str) -> bool:
        return await self.execute(
            "INSERT INTO demand_events(period, demand_class, renter, kind) VALUES(?, ?, ?, ?) ON CONFLICT DO NOTHING",
            (period, demand_class, renter, kind)) > 0

    async def demand_rows(self, first_period: int, last_period: int) -> list[aiosqlite.Row]:
        return await self.all(
            "SELECT period, demand_class, renter, kind FROM demand_events WHERE period BETWEEN ? AND ?",
            (first_period, last_period))


def _lease(row: aiosqlite.Row) -> LeaseRecord:
    return LeaseRecord(**{name: row[name] for name in LEASE_COLUMNS})
