"""Regression (integration): a transaction whose caller is cancelled while ``BEGIN`` is pending must not leave the
connection inside a transaction (seen as a gateway that could not persist anything, nor close, after a loop was
cancelled at shutdown)."""

from __future__ import annotations

import asyncio
import contextlib
from pathlib import Path

from spare.gateway.db import Database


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
