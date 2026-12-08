"""The gateway database: cancellation safety of transactions (a transaction whose caller is cancelled while
``BEGIN`` is pending must not leave the connection inside a transaction) and the schema migration."""

from __future__ import annotations

import asyncio
import contextlib
import sqlite3
from pathlib import Path

import pytest

from spare.gateway.db import Database, DatabaseError


async def test_cancelled_begin_leaves_the_database_usable(tmp_path: Path) -> None:
    db = Database(tmp_path / "gateway.sqlite3")
    await db.open()
    try:
        entered = asyncio.Event()

        async def writer() -> None:
            async with db.transaction() as tx:
                entered.set()
                await tx.set_meta("never", "written")

        task = asyncio.create_task(writer())
        await asyncio.sleep(0)  # the writer queued BEGIN and waits for it
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        assert not entered.is_set()
        async with db.transaction() as tx:
            await tx.set_meta("after", "ok")
        async with db.read() as tx:
            assert await tx.get_meta("after") == "ok"
            assert await tx.get_meta("never") is None
    finally:
        await db.close()


async def test_cancelled_body_rolls_back(tmp_path: Path) -> None:
    db = Database(tmp_path / "gateway.sqlite3")
    await db.open()
    try:
        started = asyncio.Event()

        async def writer() -> None:
            async with db.transaction() as tx:
                await tx.set_meta("half", "done")
                started.set()
                await asyncio.sleep(10)

        task = asyncio.create_task(writer())
        await started.wait()
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        async with db.transaction() as tx:
            await tx.set_meta("next", "ok")
        async with db.read() as tx:
            assert await tx.get_meta("half") is None and await tx.get_meta("next") == "ok"
    finally:
        await db.close()


async def _schema_1(path: Path, *, closed_periods: int) -> None:
    """A schema 1 database: leases without stop_reason, the old available_snapshots table."""
    db = Database(path)
    await db.open()
    await db.close()
    with sqlite3.connect(path) as conn:
        conn.executescript("""
            CREATE TABLE leases_v1 AS SELECT * FROM leases;
            DROP TABLE leases;
            ALTER TABLE leases_v1 DROP COLUMN stop_reason;
            ALTER TABLE leases_v1 RENAME TO leases;
            CREATE TABLE available_snapshots (period INTEGER PRIMARY KEY, device_pubs_json TEXT NOT NULL,
                                              taken_ms INTEGER NOT NULL);
            UPDATE meta SET value = '1' WHERE key = 'schema_version';""")
        for period in range(closed_periods):
            conn.execute("INSERT INTO period_headers VALUES (?, ?, '{}', 0)", (period, "ab" * 32))


async def test_a_schema_1_database_without_ledger_periods_is_migrated(tmp_path: Path) -> None:
    path = tmp_path / "gateway.sqlite3"
    await _schema_1(path, closed_periods=0)
    db = Database(path)
    await db.open()
    try:
        async with db.read() as tx:
            assert await tx.get_meta("schema_version") == "5"
            columns = {row[1] for row in await tx.all("PRAGMA table_info(leases)")}
            tables = {row[0] for row in await tx.all("SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert "stop_reason" in columns
        assert "available_snapshots" not in tables and {"period_uptime", "device_periods", "available_sets"} <= tables
    finally:
        await db.close()


async def test_a_schema_1_ledger_cannot_be_continued(tmp_path: Path) -> None:
    """Its period headers have no up_ms, so the next header could not chain to them."""
    path = tmp_path / "gateway.sqlite3"
    await _schema_1(path, closed_periods=2)
    with pytest.raises(DatabaseError, match="new state directory"):
        await Database(path).open()


async def _schema_2(path: Path, *, closed_periods: int) -> None:
    """A schema 2 database: one buyback per run, balance entries without refunds, an account with a credit."""
    db = Database(path)
    await db.open()
    await db.close()
    with sqlite3.connect(path) as conn:
        conn.executescript("""
            DROP TABLE buyback_runs; DROP TABLE buyback_burns; DROP TABLE buyback_owed;
            DROP TABLE card_refunds; DROP TABLE card_disputes; DROP TABLE balance_entries;
            CREATE TABLE buyback_runs (last_period INTEGER PRIMARY KEY, first_period INTEGER NOT NULL,
                revenue_json TEXT NOT NULL, amount_uusd INTEGER NOT NULL, amount_rao INTEGER NOT NULL,
                tao_usd_uusd INTEGER NOT NULL, status TEXT NOT NULL, submit_block INTEGER NOT NULL, block INTEGER,
                extrinsic_index INTEGER, updated_ms INTEGER NOT NULL);
            CREATE TABLE buybacks (block INTEGER NOT NULL, idx INTEGER NOT NULL, amount_rao INTEGER NOT NULL,
                period INTEGER NOT NULL, run_last_period INTEGER NOT NULL, PRIMARY KEY (block, idx));
            CREATE TABLE balance_entries (id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id TEXT NOT NULL REFERENCES accounts(account_id), rail TEXT NOT NULL,
                kind TEXT NOT NULL CHECK (kind IN ('credit', 'charge')), amount_uusd INTEGER NOT NULL,
                ref TEXT NOT NULL, rail_ref TEXT NOT NULL, created_ms INTEGER NOT NULL, UNIQUE (kind, ref));
            CREATE INDEX balance_entries_account ON balance_entries(account_id, rail);
            INSERT INTO accounts VALUES ('acct_0000000000000001', 'r1', 0, 0);
            INSERT INTO balance_entries(account_id, rail, kind, amount_uusd, ref, rail_ref, created_ms)
                VALUES ('acct_0000000000000001', 'card', 'credit', 5000000, 'tu_1', 'pi_1', 0);
            UPDATE meta SET value = '2' WHERE key = 'schema_version';""")
        for period in range(closed_periods):
            conn.execute("INSERT INTO period_headers VALUES (?, ?, '{}', 0)", (period, "ab" * 32))


async def test_a_schema_2_database_without_ledger_periods_is_migrated(tmp_path: Path) -> None:
    path = tmp_path / "gateway.sqlite3"
    await _schema_2(path, closed_periods=0)
    db = Database(path)
    await db.open()
    try:
        async with db.transaction() as tx:
            assert await tx.get_meta("schema_version") == "5"
            tables = {row[0] for row in await tx.all("SELECT name FROM sqlite_master WHERE type = 'table'")}
            indexes = {row[0] for row in await tx.all("SELECT name FROM sqlite_master WHERE type = 'index'")}
            await tx.execute("INSERT INTO balance_entries(account_id, rail, kind, amount_uusd, ref, rail_ref, "
                             "created_ms) VALUES ('acct_0000000000000001', 'card', 'refund', -1, 'refund:1', 'pi_1', "
                             "0)")
            entries = await tx.all("SELECT kind, amount_uusd FROM balance_entries ORDER BY id")
        assert {"buyback_burns", "buyback_owed", "card_refunds", "card_disputes"} <= tables
        assert "buybacks" not in tables and "balance_entries_v2" not in tables
        assert "balance_entries_account" in indexes
        assert [tuple(row) for row in entries] == [("credit", 5_000_000), ("refund", -1)]
    finally:
        await db.close()


async def test_a_schema_2_ledger_cannot_be_continued(tmp_path: Path) -> None:
    """Its period headers name gamma_spent_cum and buybacks without a hotkey: the next header could not chain."""
    path = tmp_path / "gateway.sqlite3"
    await _schema_2(path, closed_periods=1)
    with pytest.raises(DatabaseError, match="schema 2.*new state directory"):
        await Database(path).open()


async def _schema_3(path: Path, *, closed_periods: int) -> None:
    """A schema 3 database: burns and owed amounts without the periods they cover."""
    db = Database(path)
    await db.open()
    await db.close()
    with sqlite3.connect(path) as conn:
        conn.executescript("""
            DROP TABLE buyback_burns; DROP TABLE buyback_owed;
            CREATE TABLE buyback_burns (run_last_period INTEGER NOT NULL, hotkey TEXT NOT NULL,
                amount_uusd INTEGER NOT NULL, amount_rao INTEGER NOT NULL, status TEXT NOT NULL, submit_block INTEGER,
                nonce INTEGER, block INTEGER, extrinsic_index INTEGER, period INTEGER, updated_ms INTEGER NOT NULL,
                PRIMARY KEY (run_last_period, hotkey));
            CREATE TABLE buyback_owed (hotkey TEXT PRIMARY KEY, amount_uusd INTEGER NOT NULL);
            UPDATE meta SET value = '3' WHERE key = 'schema_version';""")
        for period in range(closed_periods):
            conn.execute("INSERT INTO period_headers VALUES (?, ?, '{}', 0)", (period, "ab" * 32))


async def test_a_schema_3_database_without_ledger_periods_is_migrated(tmp_path: Path) -> None:
    path = tmp_path / "gateway.sqlite3"
    await _schema_3(path, closed_periods=0)
    db = Database(path)
    await db.open()
    try:
        async with db.read() as tx:
            assert await tx.get_meta("schema_version") == "5"
            burns = {row[1] for row in await tx.all("PRAGMA table_info(buyback_burns)")}
            owed = {row[1] for row in await tx.all("PRAGMA table_info(buyback_owed)")}
            indexes = {row[0] for row in await tx.all("SELECT name FROM sqlite_master WHERE type = 'index'")}
        assert "first_period" in burns and "since_period" in owed
        assert {"buyback_burns_status", "buyback_burns_period"} <= indexes
    finally:
        await db.close()


async def test_a_schema_3_ledger_cannot_be_continued(tmp_path: Path) -> None:
    """Its headers list burns without the periods they cover: the next header could not chain to them."""
    path = tmp_path / "gateway.sqlite3"
    await _schema_3(path, closed_periods=1)
    with pytest.raises(DatabaseError, match="schema 3.*new state directory"):
        await Database(path).open()


async def test_a_schema_4_ledger_is_continued(tmp_path: Path) -> None:
    """Schema 5 only adds what the refunds of a card payment took back per lease: a schema 4 database moves on with
    its closed periods."""
    path = tmp_path / "gateway.sqlite3"
    db = Database(path)
    await db.open()
    await db.close()
    with sqlite3.connect(path) as conn:
        conn.executescript("DROP TABLE card_refund_leases; UPDATE meta SET value = '4' WHERE key = 'schema_version';")
        conn.execute("INSERT INTO period_headers VALUES (7, ?, '{}', 0)", ("ab" * 32,))
    await db.open()
    try:
        async with db.read() as tx:
            assert await tx.get_meta("schema_version") == "5"
            assert await tx.latest_period() == 7
            assert {row[1] for row in await tx.all("PRAGMA table_info(card_refund_leases)")} == {
                "payment_intent", "lease_id", "taken_uusd"}
    finally:
        await db.close()
