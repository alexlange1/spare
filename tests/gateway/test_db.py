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
            assert await tx.get_meta("schema_version") == "2"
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
