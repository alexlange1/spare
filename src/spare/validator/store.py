"""The validator's SQLite state (docs/ARCHITECTURE.md §14): one writer, WAL, idempotent upserts on natural keys.

Everything that feeds scoring lives here and is recomputed from these tables on every scoring round, never from
in-memory counters, so a restart (or a repeated scan) cannot double count:

* ``meta``                    small key/value facts: the chain cursor, the gateway's first ledger period, the
                              last published status document;
* ``blocks``                  block timestamps the validator needed (chain time, never the local clock);
* ``chain_snapshots``         emission facts and TAO/USD at pinned blocks;
* ``commitments``             the owner hotkey's ``sp1`` ledger commitments (period, hash, block, timestamp);
* ``device_set_commitments``  every miner's ``sd1`` commitment, with the device set once its root reproduces;
* ``commitment_watch``        per hotkey, the block of the newest commitment already ingested;
* ``buyback_events``          ``AddStakeBurn`` and ``GammaMinted`` events keyed by ``(block, idx)``;
* ``devices``                 announcements that proved their ``device_pub``, per ``(device_pub, miner_hotkey)``;
* ``bundles``                 raw attestation bundles (the verification queue, pruned by period),
                              ``bundle_verdicts`` the verdicts per ``(device_pub, attest_period, miner_hotkey)``,
                              ``kid_bindings`` every verified ``(device_pub, device_id)``;
* ``probes``                  liveness probes keyed by nonce;
* ``hidden_jobs``             hidden-job leases keyed by ``lease_id`` (``LeaseClosed`` JSON, seed, outcome);
* ``period_files``, ``period_available`` (each phone's admitted time and lease ends of a period whose available
                              set verified), ``period_verdicts``, ``leaf_audits``, ``fraud_evidence``: the ledger
                              checks;
* ``weight_sets``             every weight vector the validator tried to set.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

import aiosqlite

from ..protocol.ledger import AvailableEntry

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 4

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS blocks (block INTEGER PRIMARY KEY, ts_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS chain_snapshots (
    block INTEGER PRIMARY KEY, tempo INTEGER NOT NULL, miner_alpha_rao_per_tempo INTEGER NOT NULL,
    moving_price_rao INTEGER NOT NULL, tao_usd_uusd INTEGER);
CREATE TABLE IF NOT EXISTS commitments (
    period INTEGER NOT NULL, header_hash TEXT NOT NULL, block INTEGER NOT NULL, ts_ms INTEGER NOT NULL,
    PRIMARY KEY (block, period, header_hash));
CREATE TABLE IF NOT EXISTS device_set_commitments (
    miner_hotkey TEXT NOT NULL, block INTEGER NOT NULL, attest_period INTEGER NOT NULL, count INTEGER NOT NULL,
    root TEXT NOT NULL, device_pubs TEXT, PRIMARY KEY (miner_hotkey, block));
CREATE TABLE IF NOT EXISTS commitment_watch (hotkey TEXT PRIMARY KEY, last_block INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS buyback_events (
    block INTEGER NOT NULL, idx INTEGER NOT NULL, kind TEXT NOT NULL, signer_coldkey TEXT NOT NULL,
    hotkey TEXT NOT NULL, amount_rao INTEGER NOT NULL, PRIMARY KEY (block, idx));
CREATE TABLE IF NOT EXISTS devices (
    device_pub TEXT NOT NULL, miner_hotkey TEXT NOT NULL, spec_json TEXT NOT NULL, host_json TEXT NOT NULL,
    updated_ms INTEGER NOT NULL, gone INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (device_pub, miner_hotkey));
CREATE TABLE IF NOT EXISTS bundles (
    device_pub TEXT NOT NULL, attest_period INTEGER NOT NULL, miner_hotkey TEXT NOT NULL, bundle_json TEXT NOT NULL,
    source TEXT NOT NULL, received_ms INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (device_pub, attest_period, miner_hotkey));
CREATE INDEX IF NOT EXISTS bundles_by_hotkey ON bundles (miner_hotkey, attest_period);
CREATE TABLE IF NOT EXISTS bundle_verdicts (
    device_pub TEXT NOT NULL, attest_period INTEGER NOT NULL, miner_hotkey TEXT NOT NULL, ok INTEGER NOT NULL,
    reasons TEXT NOT NULL, shadow_reasons TEXT NOT NULL, device_id TEXT, identity_spki TEXT, model TEXT,
    model_slug TEXT, android_release TEXT, cert_serials TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
    verified_ms INTEGER NOT NULL, factory_batches TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (device_pub, attest_period, miner_hotkey));
CREATE INDEX IF NOT EXISTS bundle_verdicts_by_hotkey ON bundle_verdicts (miner_hotkey, attest_period);
CREATE TABLE IF NOT EXISTS kid_bindings (
    device_pub TEXT NOT NULL, device_id TEXT NOT NULL, first_seen_ms INTEGER NOT NULL,
    PRIMARY KEY (device_pub, device_id));
CREATE TABLE IF NOT EXISTS probes (
    nonce TEXT PRIMARY KEY, device_pub TEXT NOT NULL, miner_hotkey TEXT NOT NULL, outcome TEXT NOT NULL,
    path TEXT NOT NULL, period INTEGER NOT NULL, sent_ms INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS probes_period ON probes (period);
CREATE TABLE IF NOT EXISTS hidden_jobs (
    lease_id TEXT PRIMARY KEY, device_pub TEXT NOT NULL, device_id TEXT NOT NULL, miner_hotkey TEXT NOT NULL,
    seed TEXT NOT NULL, outcome TEXT NOT NULL, reason TEXT NOT NULL, lease_closed TEXT, leaf_period INTEGER,
    leaf_status TEXT NOT NULL, started_ms INTEGER NOT NULL, ended_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS period_files (
    period INTEGER PRIMARY KEY, header_hash TEXT NOT NULL, file_json TEXT NOT NULL, file_verdict TEXT NOT NULL,
    fetched_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS period_available (
    period INTEGER NOT NULL, device_pub TEXT NOT NULL, admitted_ms INTEGER NOT NULL, leases INTEGER NOT NULL,
    failures INTEGER NOT NULL, PRIMARY KEY (period, device_pub));
CREATE TABLE IF NOT EXISTS period_available_checked (period INTEGER PRIMARY KEY, ok INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS period_verdicts (
    period INTEGER PRIMARY KEY, verdict TEXT NOT NULL, header_hash TEXT, updated_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS leaf_audits (
    period INTEGER NOT NULL, lease_id TEXT NOT NULL, adj_seq INTEGER NOT NULL, kind TEXT NOT NULL,
    ok INTEGER NOT NULL, detail TEXT NOT NULL, PRIMARY KEY (period, lease_id, adj_seq, kind));
CREATE TABLE IF NOT EXISTS fraud_evidence (
    kind TEXT NOT NULL, ref TEXT NOT NULL, period INTEGER, detail TEXT NOT NULL, observed_ms INTEGER NOT NULL,
    PRIMARY KEY (kind, ref));
CREATE TABLE IF NOT EXISTS weight_sets (
    end_block INTEGER PRIMARY KEY, window_start INTEGER NOT NULL, window_end INTEGER NOT NULL,
    weights_json TEXT NOT NULL, success INTEGER NOT NULL, message TEXT NOT NULL, tx_block INTEGER,
    created_ms INTEGER NOT NULL);
"""

# Schema 1 -> 2: devices keyed by (device_pub, miner_hotkey), bundles.attempts, bundle_verdicts.factory_batches.
_MIGRATE_1_TO_2 = """
CREATE TABLE devices_v2 (
    device_pub TEXT NOT NULL, miner_hotkey TEXT NOT NULL, spec_json TEXT NOT NULL, host_json TEXT NOT NULL,
    updated_ms INTEGER NOT NULL, gone INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (device_pub, miner_hotkey));
INSERT INTO devices_v2 (device_pub, miner_hotkey, spec_json, host_json, updated_ms, gone)
    SELECT device_pub, miner_hotkey, spec_json, host_json, updated_ms, gone FROM devices;
DROP TABLE devices;
ALTER TABLE devices_v2 RENAME TO devices;
ALTER TABLE bundles ADD COLUMN attempts INTEGER NOT NULL DEFAULT 1;
ALTER TABLE bundle_verdicts ADD COLUMN factory_batches TEXT NOT NULL DEFAULT '[]';
UPDATE meta SET value = '2' WHERE key = 'schema_version';
"""

# Schema 2 -> 3: period headers gained up_ms and available sets hold device_pub|admitted_ms|leases|failures. Stored
# period files of the old format cannot be read any more, so the ledger checks start over from the gateway's head.
_MIGRATE_2_TO_3 = """
DROP TABLE period_available;
CREATE TABLE period_available (
    period INTEGER NOT NULL, device_pub TEXT NOT NULL, admitted_ms INTEGER NOT NULL, leases INTEGER NOT NULL,
    failures INTEGER NOT NULL, PRIMARY KEY (period, device_pub));
DELETE FROM period_available_checked;
DELETE FROM period_files;
DELETE FROM period_verdicts;
DELETE FROM leaf_audits;
DELETE FROM meta WHERE key IN ('ledger_from_period', 'first_ledger_period');
UPDATE meta SET value = '3' WHERE key = 'schema_version';
"""

# Schema 3 -> 4: period headers carry gamma_spent_cum_uusd and gamma_revenue_cum_uusd and buybacks name their hotkey,
# so stored period files of the old format cannot be read: the ledger checks start over from the gateway's head.
_MIGRATE_3_TO_4 = """
DELETE FROM period_available;
DELETE FROM period_available_checked;
DELETE FROM period_files;
DELETE FROM period_verdicts;
DELETE FROM leaf_audits;
DELETE FROM meta WHERE key IN ('ledger_from_period', 'first_ledger_period');
UPDATE meta SET value = '4' WHERE key = 'schema_version';
"""

META_CHAIN_CURSOR = "chain_cursor"
META_FIRST_LEDGER_PERIOD = "first_ledger_period"
META_LAST_STATUS = "last_status"
META_SCHEMA_VERSION = "schema_version"


class JobOutcome(StrEnum):
    """Final state of a hidden job. ``ABORTED`` (our own side failed) is never counted against the miner."""

    PASSED = "passed"
    FAILED = "failed"
    ABORTED = "aborted"


class LeafStatus(StrEnum):
    """Comparison of a hidden job's own leaf with the published one."""

    PENDING = "pending"  # the period file is not verified yet
    MATCH = "match"
    MISMATCH = "mismatch"
    NONE = "none"  # the lease never started: no leaf to compare


@dataclass(frozen=True)
class VerdictRow:
    device_pub: str
    attest_period: int
    miner_hotkey: str
    ok: bool
    reasons: tuple[str, ...]
    shadow_reasons: tuple[str, ...]
    device_id: str | None
    identity_spki: bytes | None
    model: str | None
    model_slug: str | None
    android_release: str | None
    cert_serials: tuple[str, ...]
    revoked: bool
    factory_batches: tuple[str, ...] = ()  # batch keys of the bundle's factory chains


@dataclass(frozen=True)
class DeviceSetRow:
    miner_hotkey: str
    block: int
    attest_period: int
    count: int
    root: str
    device_pubs: frozenset[str] | None


@dataclass(frozen=True)
class ProbeRow:
    nonce: str
    device_pub: str
    miner_hotkey: str
    outcome: str
    path: str
    period: int
    sent_ms: int


@dataclass(frozen=True)
class HiddenJobRow:
    lease_id: str
    device_pub: str
    device_id: str
    miner_hotkey: str
    seed: str
    outcome: JobOutcome
    reason: str
    lease_closed: str | None
    leaf_period: int | None
    leaf_status: LeafStatus
    started_ms: int
    ended_ms: int


@dataclass(frozen=True)
class BuybackRow:
    block: int
    idx: int
    kind: str
    signer_coldkey: str
    hotkey: str
    amount_rao: int


@dataclass(frozen=True)
class SnapshotRow:
    block: int
    tempo: int
    miner_alpha_rao_per_tempo: int
    moving_price_rao: int
    tao_usd_uusd: int | None


class StoreClosed(RuntimeError):
    """The store was used before :meth:`ValidatorStore.open` or after :meth:`ValidatorStore.close`."""


class ValidatorStore:
    """Async SQLite store. One connection per process; writes are serialised by a lock and committed at once."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._db: aiosqlite.Connection | None = None
        self._lock = asyncio.Lock()

    @property
    def path(self) -> Path:
        return self._path

    async def open(self) -> None:
        """Open (and create) the database in WAL mode. Idempotent."""
        if self._db is not None:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        db = await aiosqlite.connect(self._path)
        try:
            await db.execute("PRAGMA journal_mode=WAL")
            await db.execute("PRAGMA synchronous=NORMAL")
            await db.execute("PRAGMA foreign_keys=ON")
            await db.executescript(_SCHEMA)
            async with db.execute("SELECT value FROM meta WHERE key = ?", (META_SCHEMA_VERSION,)) as cur:
                row = await cur.fetchone()
            version = None if row is None else str(row[0])
            if version == "1":
                await db.executescript(_MIGRATE_1_TO_2)
                version = "2"
            if version == "2":
                await db.executescript(_MIGRATE_2_TO_3)
                version = "3"
            if version == "3":
                await db.executescript(_MIGRATE_3_TO_4)
                logger.info("validator store migrated to schema 4", extra={"event": "store_migrated"})
            await db.execute("INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)",
                             (META_SCHEMA_VERSION, str(SCHEMA_VERSION)))
            await db.commit()
        except BaseException:
            await db.close()
            raise
        self._db = db
        logger.info("validator store opened", extra={"event": "store_opened", "path": str(self._path)})

    async def close(self) -> None:
        if self._db is not None:
            db, self._db = self._db, None
            await db.close()

    def _conn(self) -> aiosqlite.Connection:
        if self._db is None:
            raise StoreClosed("validator store is not open")
        return self._db

    async def _write(self, sql: str, params: Sequence[Any] = ()) -> int:
        async with self._lock:
            db = self._conn()
            cursor = await db.execute(sql, params)
            await db.commit()
            return cursor.rowcount

    async def _write_many(self, statements: Iterable[tuple[str, Sequence[Any]]]) -> None:
        """Several statements in one transaction (all or nothing)."""
        async with self._lock:
            db = self._conn()
            try:
                for sql, params in statements:
                    await db.execute(sql, params)
                await db.commit()
            except BaseException:
                await db.rollback()
                raise

    async def _all(self, sql: str, params: Sequence[Any] = ()) -> list[tuple[Any, ...]]:
        db = self._conn()
        async with db.execute(sql, params) as cursor:
            return [tuple(row) for row in await cursor.fetchall()]

    async def _one(self, sql: str, params: Sequence[Any] = ()) -> tuple[Any, ...] | None:
        rows = await self._all(sql, params)
        return rows[0] if rows else None

    # ------------------------------------------------------------------ meta

    async def get_meta(self, key: str) -> str | None:
        row = await self._one("SELECT value FROM meta WHERE key = ?", (key,))
        return None if row is None else str(row[0])

    async def set_meta(self, key: str, value: str) -> None:
        await self._write("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = "
                          "excluded.value", (key, value))

    async def chain_cursor(self) -> int | None:
        value = await self.get_meta(META_CHAIN_CURSOR)
        return None if value is None else int(value)

    async def set_chain_cursor(self, block: int) -> None:
        await self.set_meta(META_CHAIN_CURSOR, str(block))

    # ------------------------------------------------------------------ chain facts

    async def put_block_times(self, times: Iterable[tuple[int, int]]) -> None:
        await self._write_many(("INSERT OR IGNORE INTO blocks (block, ts_ms) VALUES (?, ?)", (b, ts))
                               for b, ts in times)

    async def block_time(self, block: int) -> int | None:
        row = await self._one("SELECT ts_ms FROM blocks WHERE block = ?", (block,))
        return None if row is None else int(row[0])

    async def put_snapshot(self, row: SnapshotRow) -> None:
        await self._write(
            "INSERT OR IGNORE INTO chain_snapshots (block, tempo, miner_alpha_rao_per_tempo, moving_price_rao, "
            "tao_usd_uusd) VALUES (?, ?, ?, ?, ?)",
            (row.block, row.tempo, row.miner_alpha_rao_per_tempo, row.moving_price_rao, row.tao_usd_uusd))

    async def snapshots(self, from_block: int, to_block: int) -> list[SnapshotRow]:
        rows = await self._all("SELECT block, tempo, miner_alpha_rao_per_tempo, moving_price_rao, tao_usd_uusd "
                               "FROM chain_snapshots WHERE block BETWEEN ? AND ? ORDER BY block",
                               (from_block, to_block))
        return [SnapshotRow(*row) for row in rows]

    async def put_owner_commitments(self, rows: Iterable[tuple[int, str, int, int]]) -> None:
        """``(period, header_hash, block, ts_ms)`` rows."""
        await self._write_many(("INSERT OR IGNORE INTO commitments (period, header_hash, block, ts_ms) "
                                "VALUES (?, ?, ?, ?)", row) for row in rows)

    async def owner_commitments(self) -> list[tuple[int, str, int, int]]:
        rows = await self._all("SELECT period, header_hash, block, ts_ms FROM commitments ORDER BY block, period")
        return [(int(p), str(h), int(b), int(t)) for p, h, b, t in rows]

    async def put_device_set_commitment(self, row: DeviceSetRow) -> None:
        await self._write(
            "INSERT OR IGNORE INTO device_set_commitments (miner_hotkey, block, attest_period, count, root, "
            "device_pubs) VALUES (?, ?, ?, ?, ?, ?)",
            (row.miner_hotkey, row.block, row.attest_period, row.count, row.root,
             None if row.device_pubs is None else json.dumps(sorted(row.device_pubs))))

    async def resolve_device_set(self, miner_hotkey: str, block: int, device_pubs: frozenset[str]) -> None:
        await self._write("UPDATE device_set_commitments SET device_pubs = ? WHERE miner_hotkey = ? AND block = ?",
                          (json.dumps(sorted(device_pubs)), miner_hotkey, block))

    async def device_set_commitments(self, *, unresolved_only: bool = False) -> list[DeviceSetRow]:
        sql = "SELECT miner_hotkey, block, attest_period, count, root, device_pubs FROM device_set_commitments"
        if unresolved_only:
            sql += " WHERE device_pubs IS NULL"
        rows = await self._all(sql + " ORDER BY miner_hotkey, block")
        return [DeviceSetRow(h, int(b), int(p), int(c), str(r), None if d is None else frozenset(json.loads(d)))
                for h, b, p, c, r, d in rows]

    async def watch_block(self, hotkey: str) -> int | None:
        row = await self._one("SELECT last_block FROM commitment_watch WHERE hotkey = ?", (hotkey,))
        return None if row is None else int(row[0])

    async def set_watch_block(self, hotkey: str, block: int) -> None:
        await self._write("INSERT INTO commitment_watch (hotkey, last_block) VALUES (?, ?) ON CONFLICT(hotkey) "
                          "DO UPDATE SET last_block = MAX(last_block, excluded.last_block)", (hotkey, block))

    async def put_buybacks(self, rows: Iterable[BuybackRow]) -> None:
        await self._write_many(("INSERT OR IGNORE INTO buyback_events (block, idx, kind, signer_coldkey, hotkey, "
                                "amount_rao) VALUES (?, ?, ?, ?, ?, ?)",
                                (r.block, r.idx, r.kind, r.signer_coldkey, r.hotkey, r.amount_rao)) for r in rows)

    async def buybacks(self, from_block: int, to_block: int) -> list[BuybackRow]:
        rows = await self._all("SELECT block, idx, kind, signer_coldkey, hotkey, amount_rao FROM buyback_events "
                               "WHERE block BETWEEN ? AND ? ORDER BY block, idx", (from_block, to_block))
        return [BuybackRow(*row) for row in rows]

    # ------------------------------------------------------------------ devices and bundles

    async def put_device(self, device_pub: str, miner_hotkey: str, spec_json: str, host_json: str,
                         now_ms: int) -> str | None:
        """Upsert the announcement of ``(device_pub, miner_hotkey)``. Returns the spec it replaced (None if new)."""
        async with self._lock:
            db = self._conn()
            async with db.execute("SELECT spec_json FROM devices WHERE device_pub = ? AND miner_hotkey = ?",
                                  (device_pub, miner_hotkey)) as cursor:
                row = await cursor.fetchone()
            await db.execute(
                "INSERT INTO devices (device_pub, miner_hotkey, spec_json, host_json, updated_ms, gone) "
                "VALUES (?, ?, ?, ?, ?, 0) ON CONFLICT(device_pub, miner_hotkey) DO UPDATE SET "
                "spec_json = excluded.spec_json, host_json = excluded.host_json, updated_ms = excluded.updated_ms, "
                "gone = 0", (device_pub, miner_hotkey, spec_json, host_json, now_ms))
            await db.commit()
        return None if row is None else str(row[0])

    async def mark_device_gone(self, device_pub: str, miner_hotkey: str) -> None:
        await self._write("UPDATE devices SET gone = 1 WHERE device_pub = ? AND miner_hotkey = ?",
                          (device_pub, miner_hotkey))

    async def device_spec_json(self, device_pub: str, miner_hotkey: str) -> str | None:
        row = await self._one("SELECT spec_json FROM devices WHERE device_pub = ? AND miner_hotkey = ?",
                              (device_pub, miner_hotkey))
        return None if row is None else str(row[0])

    async def prune_devices(self, updated_before_ms: int) -> int:
        """Forget announcements not refreshed since ``updated_before_ms`` (a live phone's bundles refresh them)."""
        return await self._write("DELETE FROM devices WHERE updated_ms < ?", (updated_before_ms,))

    async def put_bundle(self, device_pub: str, attest_period: int, miner_hotkey: str, bundle_json: str,
                         source: str, now_ms: int) -> bool:
        """Store a raw bundle; False if this exact (device, period, hotkey) was already stored."""
        changed = await self._write(
            "INSERT OR IGNORE INTO bundles (device_pub, attest_period, miner_hotkey, bundle_json, source, "
            "received_ms) VALUES (?, ?, ?, ?, ?, ?)",
            (device_pub, attest_period, miner_hotkey, bundle_json, source, now_ms))
        return changed > 0

    async def replace_bundle(self, device_pub: str, attest_period: int, miner_hotkey: str, bundle_json: str,
                             source: str, now_ms: int, *, max_attempts: int) -> bool:
        """Replace a stored bundle unless ``max_attempts`` bundles were stored for that key. True if replaced."""
        changed = await self._write(
            "UPDATE bundles SET bundle_json = ?, source = ?, received_ms = ?, attempts = attempts + 1 "
            "WHERE device_pub = ? AND attest_period = ? AND miner_hotkey = ? AND attempts < ?",
            (bundle_json, source, now_ms, device_pub, attest_period, miner_hotkey, max_attempts))
        return changed > 0

    async def prune_bundles(self, before_period: int) -> int:
        """Drop stored bundles of attestation periods before ``before_period`` (their verdicts stay)."""
        return await self._write("DELETE FROM bundles WHERE attest_period < ?", (before_period,))


    async def bundle_json(self, device_pub: str, attest_period: int, miner_hotkey: str) -> str | None:
        row = await self._one("SELECT bundle_json FROM bundles WHERE device_pub = ? AND attest_period = ? AND "
                              "miner_hotkey = ?", (device_pub, attest_period, miner_hotkey))
        return None if row is None else str(row[0])

    async def pushed_device_pubs(self, miner_hotkey: str, attest_period: int) -> frozenset[str]:
        """Every ``device_pub`` ``miner_hotkey`` pushed a bundle for in ``attest_period``: the stored bundles plus
        the verdicts (a bundle of an unproven identity leaves only its rejection, and old bundles are pruned)."""
        rows = await self._all(
            "SELECT device_pub FROM bundles WHERE miner_hotkey = ? AND attest_period = ? "
            "UNION SELECT device_pub FROM bundle_verdicts WHERE miner_hotkey = ? AND attest_period = ?",
            (miner_hotkey, attest_period, miner_hotkey, attest_period))
        return frozenset(str(r[0]) for r in rows)

    async def unverified_bundles(self, min_period: int, max_period: int) -> list[tuple[str, int, str]]:
        """``(device_pub, attest_period, miner_hotkey)`` of stored bundles in ``[min_period, max_period]`` without
        a verdict (load each with :meth:`bundle_json`)."""
        rows = await self._all(
            "SELECT b.device_pub, b.attest_period, b.miner_hotkey FROM bundles b "
            "LEFT JOIN bundle_verdicts v ON v.device_pub = b.device_pub AND v.attest_period = b.attest_period "
            "AND v.miner_hotkey = b.miner_hotkey WHERE v.device_pub IS NULL AND b.attest_period BETWEEN ? AND ? "
            "ORDER BY b.attest_period, b.device_pub", (min_period, max_period))
        return [(str(d), int(p), str(h)) for d, p, h in rows]

    async def put_verdict(self, row: VerdictRow, now_ms: int) -> None:
        """Upsert a verdict. An ``ok`` verdict is never replaced by a rejection of a re-sent bundle (a miner can
        only hurt itself by re-sending), but a rejection is replaced by a later ``ok``."""
        await self._write(
            "INSERT INTO bundle_verdicts (device_pub, attest_period, miner_hotkey, ok, reasons, shadow_reasons, "
            "device_id, identity_spki, model, model_slug, android_release, cert_serials, revoked, verified_ms, "
            "factory_batches) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(device_pub, attest_period, miner_hotkey) "
            "DO UPDATE SET ok = excluded.ok, reasons = excluded.reasons, "
            "shadow_reasons = excluded.shadow_reasons, device_id = excluded.device_id, "
            "identity_spki = excluded.identity_spki, model = excluded.model, model_slug = excluded.model_slug, "
            "android_release = excluded.android_release, cert_serials = excluded.cert_serials, "
            "revoked = excluded.revoked, verified_ms = excluded.verified_ms, "
            "factory_batches = excluded.factory_batches WHERE bundle_verdicts.ok = 0",
            (row.device_pub, row.attest_period, row.miner_hotkey, int(row.ok), json.dumps(list(row.reasons)),
             json.dumps(list(row.shadow_reasons)), row.device_id,
             None if row.identity_spki is None else row.identity_spki.hex(), row.model, row.model_slug,
             row.android_release, json.dumps(list(row.cert_serials)), int(row.revoked), now_ms,
             json.dumps(list(row.factory_batches))))

    async def delete_verdict(self, device_pub: str, attest_period: int, miner_hotkey: str) -> None:
        """Drop a rejection so a re-sent bundle is verified again (``ok`` verdicts are never deleted)."""
        await self._write("DELETE FROM bundle_verdicts WHERE device_pub = ? AND attest_period = ? AND "
                          "miner_hotkey = ? AND ok = 0", (device_pub, attest_period, miner_hotkey))

    async def forget_rejections(self, device_pub: str, miner_hotkey: str, min_period: int) -> int:
        """Drop the rejections of ``(device_pub, miner_hotkey)`` from ``min_period`` on (their stored bundles are
        verified again). Returns how many."""
        return await self._write("DELETE FROM bundle_verdicts WHERE device_pub = ? AND miner_hotkey = ? AND "
                                 "attest_period >= ? AND ok = 0", (device_pub, miner_hotkey, min_period))

    async def forget_rejections_for(self, reasons: Sequence[str], min_period: int) -> int:
        """Drop every rejection from ``min_period`` on whose reasons are exactly ``reasons``. Returns how many."""
        return await self._write("DELETE FROM bundle_verdicts WHERE reasons = ? AND attest_period >= ? AND ok = 0",
                                 (json.dumps(list(reasons)), min_period))

    async def has_verdict(self, device_pub: str, attest_period: int, miner_hotkey: str, *, ok: bool = False) -> bool:
        """True if a verdict (an ``ok`` one, with ``ok``) exists for that key."""
        row = await self._one("SELECT 1 FROM bundle_verdicts WHERE device_pub = ? AND attest_period = ? AND "
                              "miner_hotkey = ? AND ok >= ?", (device_pub, attest_period, miner_hotkey, int(ok)))
        return row is not None

    async def mark_revoked(self, device_pub: str, attest_period: int, miner_hotkey: str) -> None:
        await self._write("UPDATE bundle_verdicts SET revoked = 1 WHERE device_pub = ? AND attest_period = ? AND "
                          "miner_hotkey = ?", (device_pub, attest_period, miner_hotkey))

    async def verdicts(self, *, min_period: int = 0, max_period: int | None = None) -> list[VerdictRow]:
        sql = ("SELECT device_pub, attest_period, miner_hotkey, ok, reasons, shadow_reasons, device_id, "
               "identity_spki, model, model_slug, android_release, cert_serials, revoked, factory_batches "
               "FROM bundle_verdicts WHERE attest_period >= ?")
        params: list[Any] = [min_period]
        if max_period is not None:
            sql += " AND attest_period <= ?"
            params.append(max_period)
        rows = await self._all(sql + " ORDER BY device_pub, attest_period, miner_hotkey", params)
        return [_verdict_row(row) for row in rows]

    async def has_ok_verdict(self, device_pub: str, miner_hotkey: str) -> bool:
        row = await self._one("SELECT 1 FROM bundle_verdicts WHERE device_pub = ? AND miner_hotkey = ? AND ok = 1 "
                              "LIMIT 1", (device_pub, miner_hotkey))
        return row is not None

    async def put_kid_binding(self, device_pub: str, device_id: str, now_ms: int) -> None:
        await self._write("INSERT OR IGNORE INTO kid_bindings (device_pub, device_id, first_seen_ms) VALUES (?, ?, ?)",
                          (device_pub, device_id, now_ms))

    async def kid_bindings(self) -> list[tuple[str, str]]:
        rows = await self._all("SELECT device_pub, device_id FROM kid_bindings ORDER BY device_pub, device_id")
        return [(str(p), str(i)) for p, i in rows]

    # ------------------------------------------------------------------ probes

    async def put_probe(self, row: ProbeRow) -> None:
        await self._write("INSERT OR IGNORE INTO probes (nonce, device_pub, miner_hotkey, outcome, path, period, "
                          "sent_ms) VALUES (?, ?, ?, ?, ?, ?, ?)",
                          (row.nonce, row.device_pub, row.miner_hotkey, row.outcome, row.path, row.period, row.sent_ms))

    async def probes(self, first_period: int, last_period: int) -> list[ProbeRow]:
        rows = await self._all("SELECT nonce, device_pub, miner_hotkey, outcome, path, period, sent_ms FROM probes "
                               "WHERE period BETWEEN ? AND ? ORDER BY nonce", (first_period, last_period))
        return [ProbeRow(*row) for row in rows]

    # ------------------------------------------------------------------ hidden jobs

    async def put_hidden_job(self, row: HiddenJobRow) -> None:
        await self._write(
            "INSERT OR IGNORE INTO hidden_jobs (lease_id, device_pub, device_id, miner_hotkey, seed, outcome, reason, "
            "lease_closed, leaf_period, leaf_status, started_ms, ended_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (row.lease_id, row.device_pub, row.device_id, row.miner_hotkey, row.seed, row.outcome.value, row.reason,
             row.lease_closed, row.leaf_period, row.leaf_status.value, row.started_ms, row.ended_ms))

    async def set_leaf_status(self, lease_id: str, status: LeafStatus) -> None:
        await self._write("UPDATE hidden_jobs SET leaf_status = ? WHERE lease_id = ?", (status.value, lease_id))

    async def hidden_jobs(self, *, ended_from_ms: int = 0, ended_to_ms: int | None = None,
                          leaf_status: LeafStatus | None = None) -> list[HiddenJobRow]:
        sql = ("SELECT lease_id, device_pub, device_id, miner_hotkey, seed, outcome, reason, lease_closed, "
               "leaf_period, leaf_status, started_ms, ended_ms FROM hidden_jobs WHERE ended_ms >= ?")
        params: list[Any] = [ended_from_ms]
        if ended_to_ms is not None:
            sql += " AND ended_ms <= ?"
            params.append(ended_to_ms)
        if leaf_status is not None:
            sql += " AND leaf_status = ?"
            params.append(leaf_status.value)
        rows = await self._all(sql + " ORDER BY lease_id", params)
        return [HiddenJobRow(r[0], r[1], r[2], r[3], r[4], JobOutcome(r[5]), r[6], r[7], r[8], LeafStatus(r[9]),
                             int(r[10]), int(r[11])) for r in rows]

    # ------------------------------------------------------------------ ledger

    async def put_period_file(self, period: int, header_hash: str, file_json: str, file_verdict: str,
                              now_ms: int) -> None:
        """First served file per period wins; a different later file is fork evidence, kept by the caller."""
        await self._write("INSERT OR IGNORE INTO period_files (period, header_hash, file_json, file_verdict, "
                          "fetched_ms) VALUES (?, ?, ?, ?, ?)", (period, header_hash, file_json, file_verdict, now_ms))

    async def period_file(self, period: int) -> tuple[str, str, str] | None:
        """``(header_hash, file_json, file_verdict)`` or None."""
        row = await self._one("SELECT header_hash, file_json, file_verdict FROM period_files WHERE period = ?",
                              (period,))
        return None if row is None else (str(row[0]), str(row[1]), str(row[2]))

    async def period_file_periods(self) -> list[int]:
        return [int(r[0]) for r in await self._all("SELECT period FROM period_files ORDER BY period")]

    async def put_available(self, period: int, entries: Iterable[AvailableEntry], ok: bool) -> None:
        """Record whether the period's available set verified, and its entries if it did."""
        statements: list[tuple[str, Sequence[Any]]] = [
            ("INSERT OR IGNORE INTO period_available (period, device_pub, admitted_ms, leases, failures) "
             "VALUES (?, ?, ?, ?, ?)", (period, e.device_pub, e.admitted_ms, e.leases, e.failures))
            for e in (entries if ok else ())]
        statements.append(("INSERT OR REPLACE INTO period_available_checked (period, ok) VALUES (?, ?)",
                           (period, int(ok))))
        await self._write_many(statements)

    async def available_checked(self, period: int) -> bool | None:
        row = await self._one("SELECT ok FROM period_available_checked WHERE period = ?", (period,))
        return None if row is None else bool(row[0])

    async def verified_available(self, first_period: int, last_period: int) -> dict[int, tuple[AvailableEntry, ...]]:
        """The entries of every period in ``[first_period, last_period]`` whose available set verified (an empty
        tuple for an empty set); periods not checked or not verified are absent."""
        checked = await self._all("SELECT period FROM period_available_checked WHERE ok = 1 AND period BETWEEN ? "
                                  "AND ?", (first_period, last_period))
        out: dict[int, list[AvailableEntry]] = {int(row[0]): [] for row in checked}
        rows = await self._all("SELECT period, device_pub, admitted_ms, leases, failures FROM period_available "
                               "WHERE period BETWEEN ? AND ? ORDER BY period, device_pub", (first_period, last_period))
        for period, pub, admitted, leases, failures in rows:
            if int(period) in out:
                out[int(period)].append(AvailableEntry(str(pub), int(admitted), int(leases), int(failures)))
        return {period: tuple(entries) for period, entries in sorted(out.items())}

    async def put_period_verdict(self, period: int, verdict: str, header_hash: str | None, now_ms: int) -> None:
        await self._write("INSERT INTO period_verdicts (period, verdict, header_hash, updated_ms) VALUES (?, ?, ?, ?) "
                          "ON CONFLICT(period) DO UPDATE SET verdict = excluded.verdict, "
                          "header_hash = excluded.header_hash, updated_ms = excluded.updated_ms",
                          (period, verdict, header_hash, now_ms))

    async def period_verdicts(self, first_period: int = 0, last_period: int | None = None) -> dict[int, str]:
        sql, params = "SELECT period, verdict FROM period_verdicts WHERE period >= ?", [first_period]
        if last_period is not None:
            sql += " AND period <= ?"
            params.append(last_period)
        return {int(p): str(v) for p, v in await self._all(sql + " ORDER BY period", params)}

    async def put_leaf_audit(self, period: int, lease_id: str, adj_seq: int, kind: str, ok: bool,
                             detail: str) -> None:
        await self._write("INSERT OR IGNORE INTO leaf_audits (period, lease_id, adj_seq, kind, ok, detail) "
                          "VALUES (?, ?, ?, ?, ?, ?)", (period, lease_id, adj_seq, kind, int(ok), detail))

    async def leaf_audited(self, period: int, lease_id: str, adj_seq: int, kind: str) -> bool:
        row = await self._one("SELECT 1 FROM leaf_audits WHERE period = ? AND lease_id = ? AND adj_seq = ? AND "
                              "kind = ?", (period, lease_id, adj_seq, kind))
        return row is not None

    async def leaf_audits(self, period: int) -> list[tuple[str, int, str, bool, str]]:
        rows = await self._all("SELECT lease_id, adj_seq, kind, ok, detail FROM leaf_audits WHERE period = ? "
                               "ORDER BY lease_id, adj_seq, kind", (period,))
        return [(str(a), int(b), str(c), bool(d), str(e)) for a, b, c, d, e in rows]

    async def put_fraud(self, kind: str, ref: str, period: int | None, detail: str, now_ms: int) -> bool:
        """Record gateway-fraud evidence; True if it is new."""
        changed = await self._write("INSERT OR IGNORE INTO fraud_evidence (kind, ref, period, detail, observed_ms) "
                                    "VALUES (?, ?, ?, ?, ?)", (kind, ref, period, detail, now_ms))
        return changed > 0

    async def fraud_evidence(self) -> list[tuple[str, str, int | None, str]]:
        rows = await self._all("SELECT kind, ref, period, detail FROM fraud_evidence ORDER BY kind, ref")
        return [(str(k), str(r), None if p is None else int(p), str(d)) for k, r, p, d in rows]

    # ------------------------------------------------------------------ weights

    async def put_weight_set(self, *, end_block: int, window: tuple[int, int], weights: dict[int, float],
                             success: bool, message: str, tx_block: int | None, now_ms: int) -> None:
        await self._write(
            "INSERT INTO weight_sets (end_block, window_start, window_end, weights_json, success, message, tx_block, "
            "created_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(end_block) DO UPDATE SET "
            "weights_json = excluded.weights_json, success = MAX(weight_sets.success, excluded.success), "
            "message = excluded.message, tx_block = COALESCE(excluded.tx_block, weight_sets.tx_block), "
            "created_ms = excluded.created_ms",
            (end_block, window[0], window[1], json.dumps({str(k): v for k, v in sorted(weights.items())}),
             int(success), message[:500], tx_block, now_ms))

    async def weight_sets(self) -> list[tuple[int, int, int, dict[int, float], bool, str, int | None]]:
        rows = await self._all("SELECT end_block, window_start, window_end, weights_json, success, message, tx_block "
                               "FROM weight_sets ORDER BY end_block")
        return [(int(e), int(s), int(w), {int(k): float(v) for k, v in json.loads(j).items()}, bool(ok), str(m),
                 None if tb is None else int(tb)) for e, s, w, j, ok, m, tb in rows]

    async def last_successful_weight_block(self) -> int | None:
        row = await self._one("SELECT MAX(tx_block) FROM weight_sets WHERE success = 1")
        return None if row is None or row[0] is None else int(row[0])


def _verdict_row(row: tuple[Any, ...]) -> VerdictRow:
    (device_pub, period, hotkey, ok, reasons, shadow, device_id, spki, model, slug, release, serials, revoked,
     batches) = row
    return VerdictRow(
        device_pub=str(device_pub), attest_period=int(period), miner_hotkey=str(hotkey), ok=bool(ok),
        reasons=tuple(json.loads(reasons)), shadow_reasons=tuple(json.loads(shadow)), device_id=device_id,
        identity_spki=None if spki is None else bytes.fromhex(spki), model=model, model_slug=slug,
        android_release=release, cert_serials=tuple(json.loads(serials)), revoked=bool(revoked),
        factory_batches=tuple(json.loads(batches)))
