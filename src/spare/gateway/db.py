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

SCHEMA_VERSION = 5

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
    kind TEXT NOT NULL CHECK (kind IN ('credit', 'charge', 'refund')),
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
    stop_reason TEXT,
    ended_ms INTEGER,
    billed_ms INTEGER,
    cost_uusd INTEGER,
    end_reason TEXT
);
CREATE INDEX IF NOT EXISTS leases_account ON leases(account_id, status);
CREATE INDEX IF NOT EXISTS leases_status ON leases(status);
-- the public stats (gateway.stats) read only these two (covering) indexes, never the lease rows
CREATE INDEX IF NOT EXISTS leases_started ON leases(started_ms);
CREATE INDEX IF NOT EXISTS leases_ended ON leases(ended_ms, billed_ms);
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
CREATE TABLE IF NOT EXISTS period_uptime (
    period INTEGER PRIMARY KEY,
    up_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS device_periods (
    period INTEGER NOT NULL,
    device_pub TEXT NOT NULL,
    admitted_ms INTEGER NOT NULL DEFAULT 0,
    leases INTEGER NOT NULL DEFAULT 0,
    failures INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (period, device_pub)
);
CREATE TABLE IF NOT EXISTS available_sets (
    period INTEGER PRIMARY KEY,
    entries_json TEXT NOT NULL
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
    tao_usd_uusd INTEGER NOT NULL,
    created_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS buyback_burns (
    run_last_period INTEGER NOT NULL,
    hotkey TEXT NOT NULL,
    first_period INTEGER NOT NULL,
    amount_uusd INTEGER NOT NULL,
    amount_rao INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'pending', 'done', 'failed')),
    submit_block INTEGER,
    nonce INTEGER,
    block INTEGER,
    extrinsic_index INTEGER,
    period INTEGER,
    updated_ms INTEGER NOT NULL,
    PRIMARY KEY (run_last_period, hotkey)
);
CREATE INDEX IF NOT EXISTS buyback_burns_status ON buyback_burns(status);
CREATE INDEX IF NOT EXISTS buyback_burns_period ON buyback_burns(period);
CREATE TABLE IF NOT EXISTS buyback_owed (
    hotkey TEXT PRIMARY KEY,
    amount_uusd INTEGER NOT NULL,
    since_period INTEGER
);
CREATE TABLE IF NOT EXISTS card_refunds (
    payment_intent TEXT PRIMARY KEY,
    refunded_uusd INTEGER NOT NULL DEFAULT 0,
    disputed_uusd INTEGER NOT NULL DEFAULT 0,
    applied_uusd INTEGER NOT NULL DEFAULT 0,
    updated_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS card_disputes (
    dispute_id TEXT PRIMARY KEY,
    payment_intent TEXT NOT NULL,
    amount_uusd INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS card_refund_leases (
    payment_intent TEXT NOT NULL,
    lease_id TEXT NOT NULL,
    taken_uusd INTEGER NOT NULL,
    PRIMARY KEY (payment_intent, lease_id)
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

# Schema 1 -> 2: leases.stop_reason, and per-period availability (period_uptime, device_periods, available_sets)
# instead of available_snapshots. Schema 1 period headers have no up_ms, so a ledger of schema 1 cannot be continued.
_MIGRATE_1_TO_2 = """
BEGIN IMMEDIATE;
ALTER TABLE leases ADD COLUMN stop_reason TEXT;
DROP TABLE IF EXISTS available_snapshots;
UPDATE meta SET value = '2' WHERE key = 'schema_version';
COMMIT;
"""

# Schema 2 -> 3: one burn per miner (buyback_runs, buyback_burns, buyback_owed instead of buyback_runs and buybacks),
# card refunds (card_refunds, card_disputes, balance entries of kind 'refund'). Schema 2 period headers name
# gamma_spent_cum and buybacks without a hotkey, so a ledger of schema 2 cannot be continued either. One script, so
# the whole step is one transaction; SCHEMA is a constant.
_MIGRATE_2_TO_3 = """
BEGIN IMMEDIATE;
DROP TABLE IF EXISTS buyback_runs;
DROP TABLE IF EXISTS buybacks;
ALTER TABLE balance_entries RENAME TO balance_entries_v2;
DROP INDEX IF EXISTS balance_entries_account;
""" + SCHEMA + """
INSERT INTO balance_entries SELECT * FROM balance_entries_v2;
DROP TABLE balance_entries_v2;
UPDATE meta SET value = '3' WHERE key = 'schema_version';
COMMIT;
"""  # noqa: S608


# Schema 3 -> 4: a burn records the periods it covers (buyback_burns.first_period up to its run's last period) and
# what a miner is owed the oldest period it holds revenue of (buyback_owed.since_period); headers list the range of
# every burn, so a ledger of schema 3 cannot be continued (its tables are empty without a closed period).
_MIGRATE_3_TO_4 = """
BEGIN IMMEDIATE;
DROP TABLE IF EXISTS buyback_burns;
DROP TABLE IF EXISTS buyback_owed;
""" + SCHEMA + """
UPDATE meta SET value = '4' WHERE key = 'schema_version';
COMMIT;
"""  # noqa: S608

# Schema 4 -> 5: card_refund_leases, what the refunds of a card payment took back from each lease it paid for. The
# table is new (SCHEMA creates it on every open) and nothing else changes, so a ledger of schema 4 is continued; what
# refunds took back before the step is not known per payment.
_MIGRATE_4_TO_5 = "UPDATE meta SET value = '5' WHERE key = 'schema_version'"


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
    stop_reason: str | None = None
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
            elif row[0] in ("1", "2", "3", "4"):
                await _migrate(conn, int(row[0]))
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

    # ------------------------------------------------------------------ availability

    async def add_up_time(self, period: int, ms: int, device_pubs: Sequence[str]) -> None:
        """Credit ``ms`` of the gateway's up time in ``period``, and as much admitted time to each of
        ``device_pubs``."""
        await self.execute(
            "INSERT INTO period_uptime(period, up_ms) VALUES(?, ?) "
            "ON CONFLICT(period) DO UPDATE SET up_ms = up_ms + excluded.up_ms", (period, ms))
        async with self._conn.executemany(
                "INSERT INTO device_periods(period, device_pub, admitted_ms) VALUES(?, ?, ?) "
                "ON CONFLICT(period, device_pub) DO UPDATE SET admitted_ms = admitted_ms + excluded.admitted_ms",
                [(period, pub, ms) for pub in device_pubs]):
            pass

    async def count_lease_end(self, period: int, device_pub: str, *, failed: bool) -> None:
        """Count a lease on ``device_pub`` that ended in ``period`` (and whether it ended as a failure)."""
        await self.execute(
            "INSERT INTO device_periods(period, device_pub, leases, failures) VALUES(?, ?, 1, ?) "
            "ON CONFLICT(period, device_pub) DO UPDATE SET leases = leases + 1, "
            "failures = failures + excluded.failures", (period, device_pub, int(failed)))

    async def counted_lease(self, device_pub: str, renter_ref: str, alloc: str, *, ended_from_ms: int,
                            ended_before_ms: int, min_billed_ms: int, failures: Sequence[str],
                            other_than: str) -> bool:
        """Whether ``renter_ref`` has a lease on ``device_pub`` other than ``other_than`` that was allocated by
        ``alloc``, ended in ``[ended_from_ms, ended_before_ms)`` for none of the ``failures`` reasons and billed at
        least ``min_billed_ms``."""
        marks = ", ".join("?" for _ in failures)
        return await self.scalar(
            "SELECT 1 FROM leases WHERE ended_ms >= ? AND ended_ms < ? AND billed_ms >= ? AND device_pub=? "  # noqa: S608
            f"AND renter_ref=? AND alloc=? AND lease_id != ? AND end_reason NOT IN ({marks}) LIMIT 1",
            (ended_from_ms, ended_before_ms, min_billed_ms, device_pub, renter_ref, alloc, other_than,
             *failures)) is not None

    async def up_time(self, period: int) -> int:
        return int(await self.scalar("SELECT up_ms FROM period_uptime WHERE period=?", (period,), 0))

    async def device_periods(self, period: int) -> list[tuple[str, int, int, int]]:
        """``(device_pub, admitted_ms, leases, failures)`` of the phones with admitted time or leases in
        ``period``, by ``device_pub``."""
        rows = await self.all(
            "SELECT device_pub, admitted_ms, leases, failures FROM device_periods WHERE period=? "
            "AND (admitted_ms > 0 OR leases > 0) ORDER BY device_pub", (period,))
        return [(str(r[0]), int(r[1]), int(r[2]), int(r[3])) for r in rows]

    async def forget_period_time(self, through_period: int) -> None:
        """Drop the running availability counts of periods up to ``through_period`` (closed: their set is kept)."""
        await self.execute("DELETE FROM period_uptime WHERE period <= ?", (through_period,))
        await self.execute("DELETE FROM device_periods WHERE period <= ?", (through_period,))

    async def put_available_set(self, period: int, entries: Sequence[str]) -> None:
        await self.execute("INSERT INTO available_sets(period, entries_json) VALUES(?, ?) ON CONFLICT DO NOTHING",
                           (period, json.dumps(sorted(entries))))

    async def available_set(self, period: int) -> list[str] | None:
        """The available-set entries rooted in the closed period's header."""
        raw = await self.scalar("SELECT entries_json FROM available_sets WHERE period=?", (period,))
        return None if raw is None else list(json.loads(raw))

    # ------------------------------------------------------------------ ledger periods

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

    async def uncommitted_periods(self) -> list[tuple[int, str]]:
        """``(period, header_hash)`` of the closed periods neither committed nor covered by a later commitment,
        oldest first."""
        rows = await self.all(
            "SELECT p.period, p.header_hash FROM period_headers p LEFT JOIN commitments c ON c.period = p.period "
            "WHERE c.status IS NULL OR c.status NOT IN ('committed', 'covered') ORDER BY p.period")
        return [(int(row[0]), str(row[1])) for row in rows]

    # ------------------------------------------------------------------ demand

    async def add_demand(self, period: int, demand_class: str, renter: str, kind: str) -> bool:
        return await self.execute(
            "INSERT INTO demand_events(period, demand_class, renter, kind) VALUES(?, ?, ?, ?) ON CONFLICT DO NOTHING",
            (period, demand_class, renter, kind)) > 0

    async def unmet_classes(self, period: int, renter: str) -> set[str]:
        """The demand classes ``renter`` (a pseudonym) counts unmet for in ``period``."""
        rows = await self.all("SELECT demand_class FROM demand_events WHERE period=? AND renter=? AND kind='unmet'",
                              (period, renter))
        return {str(row[0]) for row in rows}

    async def demand_rows(self, first_period: int, last_period: int) -> list[aiosqlite.Row]:
        return await self.all(
            "SELECT period, demand_class, renter, kind FROM demand_events WHERE period BETWEEN ? AND ?",
            (first_period, last_period))


async def _migrate(conn: aiosqlite.Connection, version: int) -> None:
    """Migrate a schema 1 to 4 database. The period headers of schemas 1 to 3 cannot be chained to (schema 1 headers
    have no up_ms, schema 2 headers the old gamma and buyback fields, schema 3 headers list burns without the periods
    they cover), so of those only a database without a closed period moves on."""
    if version <= 3:
        async with conn.execute("SELECT COUNT(*) FROM period_headers") as cur:
            row = await cur.fetchone()
        if row is not None and row[0]:
            raise DatabaseError(f"the database holds ledger periods of schema {version}, whose headers the current "
                                "ledger cannot chain to: start the gateway on a new state directory "
                                "(scripts.local_stack --reset)")
        if version == 1:
            await conn.executescript(_MIGRATE_1_TO_2)
        if version <= 2:
            await conn.executescript(_MIGRATE_2_TO_3)
        await conn.executescript(_MIGRATE_3_TO_4)
    await conn.execute(_MIGRATE_4_TO_5)
    log.info("gateway database migrated to schema %d", SCHEMA_VERSION, extra={"event": "db_migrated"})


def _lease(row: aiosqlite.Row) -> LeaseRecord:
    return LeaseRecord(**{name: row[name] for name in LEASE_COLUMNS})
