"""``GET /v1/network/stats``: supply and usage only (no scores, no miner identities beyond counts).

The route is public, so the document is computed at most once per :data:`STATS_TTL_MS`: concurrent callers share
one computation, whose lease queries read the ``leases_started`` and ``leases_ended`` indexes only (never the rows),
so it holds the gateway's database lock briefly however long the lease history grows.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from datetime import UTC, datetime

from ..protocol.status import DayMinutes, NetworkStats
from .db import Database
from .ledger_writer import LedgerWriter
from .registry import Registry
from .util import DAY_MS, MS_PER_MIN, Clock

STATS_DAYS = 7
STATS_TTL_MS = 5_000
LEASES_SINCE_SQL = "SELECT COUNT(*) FROM leases WHERE started_ms >= ?"
BILLED_SINCE_SQL = "SELECT COALESCE(SUM(billed_ms), 0) FROM leases WHERE ended_ms >= ?"
BILLED_BY_DAY_SQL = ("SELECT (ended_ms - ended_ms % ?) AS day, SUM(billed_ms) FROM leases "
                     "WHERE ended_ms >= ? AND billed_ms > 0 GROUP BY day")


class StatsService:
    """Builds :class:`NetworkStats` from the registry (supply) and the lease table (usage)."""

    def __init__(self, db: Database, registry: Registry, writer: LedgerWriter, clock: Clock, *, netuid: int,
                 price_uusd_per_min: int) -> None:
        self._db = db
        self._registry = registry
        self._writer = writer
        self._clock = clock
        self._netuid = netuid
        self._price = price_uusd_per_min
        self._cached: NetworkStats | None = None
        self._computing = asyncio.Lock()

    async def stats(self) -> NetworkStats:
        """The public stats document, at most :data:`STATS_TTL_MS` old."""
        cached = self._fresh()
        if cached is None:
            async with self._computing:  # one computation at a time: the callers queued behind it get its result
                cached = self._fresh()
                if cached is None:
                    cached = self._cached = await self._compute()
        return cached

    def _fresh(self) -> NetworkStats | None:
        cached = self._cached
        if cached is not None and 0 <= self._clock() - cached.generated_ms < STATS_TTL_MS:
            return cached
        return None

    async def _compute(self) -> NetworkStats:
        now = self._clock()
        online = self._registry.online()
        today = now - now % DAY_MS
        first_day = today - (STATS_DAYS - 1) * DAY_MS
        async with self._db.read() as tx:
            leases_24h = await tx.scalar(LEASES_SINCE_SQL, (now - DAY_MS,), 0)
            billed_24h = await tx.scalar(BILLED_SINCE_SQL, (now - DAY_MS,), 0)
            rows = await tx.all(BILLED_BY_DAY_SQL, (DAY_MS, first_day))
        by_day = {int(row[0]): int(row[1]) for row in rows}
        days = [DayMinutes(day=datetime.fromtimestamp(d / 1000, UTC).strftime("%Y-%m-%d"),
                           minutes=by_day.get(d, 0) // MS_PER_MIN)
                for d in range(first_day, today + 1, DAY_MS)]
        return NetworkStats(
            generated_ms=now, netuid=self._netuid, phones_online=len(online),
            phones_leased=sum(1 for d in online if d.lease_id is not None),
            miners_online=len({d.miner_hotkey for d in online}),
            countries=dict(sorted(Counter(d.country for d in online).items())),
            models=dict(sorted(Counter(d.model_slug for d in online).items())),
            leases_24h=int(leases_24h), minutes_24h=int(billed_24h) // MS_PER_MIN, minutes_by_day=days,
            price_uusd_per_min=self._price, ledger_head=await self._writer.head())
