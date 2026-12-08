"""The public network stats (SEC-9 / ROB-10): computed at most once per STATS_TTL_MS however many callers ask at once,
and from covering indexes only, so they never hold the gateway's database lock for a scan of the lease history."""

from __future__ import annotations

import asyncio
import sqlite3
from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager
from pathlib import Path
from typing import Any

import pytest

from spare.gateway.db import Database, Tx
from spare.gateway.stats import (
    BILLED_BY_DAY_SQL,
    BILLED_SINCE_SQL,
    LEASES_SINCE_SQL,
    STATS_TTL_MS,
    StatsService,
)
from spare.gateway.util import DAY_MS


class CountingDatabase(Database):
    def __init__(self, path: Path) -> None:
        super().__init__(path)
        self.reads = 0

    def read(self) -> AbstractAsyncContextManager[Tx]:
        self.reads += 1
        return super().read()


class NoPhones:
    def online(self) -> list[Any]:
        return []


class NoLedger:
    async def head(self) -> None:
        return None


@pytest.fixture
async def db(tmp_path: Path) -> AsyncIterator[CountingDatabase]:
    database = CountingDatabase(tmp_path / "gateway.sqlite3")
    await database.open()
    try:
        yield database
    finally:
        await database.close()


async def test_concurrent_callers_share_one_computation_per_ttl(db: CountingDatabase) -> None:
    now = [100 * DAY_MS]
    stats = StatsService(db, NoPhones(), NoLedger(), lambda: now[0], netuid=2,  # type: ignore[arg-type]
                         price_uusd_per_min=30_000)
    docs = await asyncio.gather(*(stats.stats() for _ in range(20)))
    assert db.reads == 1 and all(doc is docs[0] for doc in docs)
    now[0] += STATS_TTL_MS - 1
    assert await stats.stats() is docs[0] and db.reads == 1
    now[0] += 1
    fresh = await stats.stats()
    assert fresh is not docs[0] and fresh.generated_ms == now[0] and db.reads == 2
    now[0] -= 1  # the clock stepped back: a document from the future is not served
    assert (await stats.stats()).generated_ms == now[0] and db.reads == 3


async def test_the_stats_queries_read_covering_indexes_only(db: CountingDatabase) -> None:
    async with db.read() as tx:
        for sql, params in ((LEASES_SINCE_SQL, (0,)), (BILLED_SINCE_SQL, (0,)), (BILLED_BY_DAY_SQL, (DAY_MS, 0))):
            plan = [str(row[-1]) for row in await tx.all("EXPLAIN QUERY PLAN " + sql, params)]
            assert plan[0].startswith("SEARCH leases USING COVERING INDEX leases_"), plan
            assert not any("SCAN leases" in step for step in plan), plan


async def test_an_existing_database_gets_the_indexes_on_open(tmp_path: Path) -> None:
    path = tmp_path / "gateway.sqlite3"
    first = Database(path)
    await first.open()
    await first.close()
    with sqlite3.connect(path) as conn:
        conn.executescript("DROP INDEX leases_started; DROP INDEX leases_ended;")
    again = Database(path)
    await again.open()
    try:
        async with again.read() as tx:
            indexes = {row[0] for row in await tx.all("SELECT name FROM sqlite_master WHERE type = 'index'")}
        assert {"leases_started", "leases_ended"} <= indexes
    finally:
        await again.close()
