"""The ledger writer (D4, ARCHITECTURE §7 "Periods"): period files, their on-chain commitments and the head.

* At each period start the set of admitted phones is snapshotted (the header's ``available_root``).
* Period ``P`` closes at ``(P+1) * period + grace``: its leaves (``end_ms // period == P``), demand, buybacks
  recorded during ``P`` and the latest gamma reading go into a header that chains to ``P-1`` by ``prev`` and is
  signed with the gateway key. Every period gets a header, also an empty one. After a restart, missed periods
  are closed oldest first.
* The owner hotkey commits ``sp1|P|<header_hash>`` for every closed period, oldest first and at most one per
  block (``commit_min_interval_blocks``). A commitment already on chain (a crash after submitting) is
  recognised and not sent twice.
"""

from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from collections.abc import Awaitable, Callable

from ..chain.adapter import ChainAdapter, ChainError
from ..config import Settings
from ..ledger.errors import PeriodBuildError
from ..ledger.period import PeriodBuilder, verify_period_file
from ..obs import METRICS
from ..protocol.common import ZERO_HASH
from ..protocol.ledger import BuybackRef, DemandStat, LedgerLeaf, PeriodFile, commitment_payload
from ..protocol.status import LedgerHead, PeriodVerdict
from .db import Database
from .keys import GatewayKeys
from .rails.gamma import META_SPENT_BLOCK, META_SPENT_CUM
from .registry import Registry
from .util import Clock

log = logging.getLogger(__name__)

META_FIRST_PERIOD = "first_period"
META_NEXT_CLOSE = "next_close_period"
META_LAST_COMMIT_BLOCK = "last_commit_block"
TICK_MAX_S = 1.0
COMMIT_RETRY_MS = 5_000

PERIODS_CLOSED = METRICS.counter("spare_gateway_periods_closed_total", "Ledger periods closed.")
COMMITS = METRICS.counter("spare_gateway_commitments_total", "Ledger commitments sent.", ("outcome",))
LEDGER_HEAD = METRICS.gauge("spare_gateway_ledger_head_period", "Latest closed ledger period.")

AfterClose = Callable[[int], Awaitable[None]]


class LedgerWriter:
    """Closes periods, persists period files and commits them."""

    def __init__(self, settings: Settings, db: Database, chain: ChainAdapter, keys: GatewayKeys, registry: Registry,
                 clock: Clock, ledger_lock: asyncio.Lock) -> None:
        self._settings = settings
        self._timing = settings.timing
        self._db = db
        self._chain = chain
        self._keys = keys
        self._registry = registry
        self._clock = clock
        self._ledger_lock = ledger_lock
        self._period_ms = self._timing.ledger_period_ms
        self._grace_ms = int(self._timing.ledger_grace_s * 1000)
        self._builder = PeriodBuilder(netuid=settings.netuid, period_ms=self._period_ms, signer=keys.signer)
        self._after_close: list[AfterClose] = []
        self._first_period: int | None = None
        self._commit_not_before_ms = 0
        self.caught_up = False

    def on_close(self, callback: AfterClose) -> None:
        """Call ``callback(period)`` after each period is closed (the buyback hook)."""
        self._after_close.append(callback)

    @property
    def period_ms(self) -> int:
        return self._period_ms

    @property
    def first_period(self) -> int:
        if self._first_period is None:
            raise RuntimeError("ledger writer not started")
        return self._first_period

    def close_time_ms(self, period: int) -> int:
        return (period + 1) * self._period_ms + self._grace_ms

    async def start(self) -> None:
        """Fix the gateway's first ledger period (the one it first ran in) on the very first start."""
        now = self._clock()
        async with self._db.transaction() as tx:
            raw = await tx.get_meta(META_FIRST_PERIOD)
            if raw is None:
                raw = str(now // self._period_ms)
                await tx.set_meta(META_FIRST_PERIOD, raw)
                await tx.set_meta(META_NEXT_CLOSE, raw)
        self._first_period = int(raw)

    # ------------------------------------------------------------------ loop

    async def run(self) -> None:
        """Snapshot, close and commit forever."""
        tick = min(TICK_MAX_S, self._period_ms / 8000)
        while True:
            await self.step()
            await asyncio.sleep(tick)

    async def step(self) -> None:
        """One round: snapshot the current period, close due periods, commit pending ones."""
        await self.snapshot_available()
        closed = await self.close_due()
        for period in closed:
            for callback in self._after_close:
                await callback(period)
        try:
            await self.commit_pending()
        except ChainError as exc:
            log.warning("ledger commit deferred: %s", type(exc).__name__, extra={"event": "commit_deferred"})

    async def snapshot_available(self) -> None:
        period = self._clock() // self._period_ms
        async with self._db.transaction() as tx:
            if await tx.available(period) is None:
                await tx.put_available(period, self._registry.available_set(), self._clock())

    async def close_due(self) -> list[int]:
        """Close every period whose close time has passed, oldest first. Returns the closed periods."""
        closed: list[int] = []
        async with self._db.read() as tx:
            next_close = int(await tx.get_meta(META_NEXT_CLOSE) or self.first_period)
        while self.close_time_ms(next_close) <= self._clock():
            await self.close_period(next_close)
            closed.append(next_close)
            next_close += 1
        self.caught_up = True
        return closed

    async def close_period(self, period: int) -> PeriodFile:
        """Build, check, persist and return the file of ``period`` (idempotent)."""
        async with self._db.read() as tx:
            existing = await tx.period_file(period)
        if existing is not None:
            return PeriodFile.model_validate_json(existing)
        async with self._ledger_lock:
            pf = await self._build(period)
        verdict, check = verify_period_file(pf, self._keys.gateway_key, pf.header.prev, expected_period=period,
                                            expected_period_ms=self._period_ms, expected_netuid=self._settings.netuid)
        if verdict is not PeriodVerdict.GOOD:
            raise PeriodBuildError(f"own period file {period} does not verify: {check.problems}")
        async with self._db.transaction() as tx:
            await tx.put_period(period, pf.header_hash, pf.model_dump_json(), self._clock())
            await tx.set_meta(META_NEXT_CLOSE, str(period + 1))
            await tx.set_commitment(period, pf.header_hash, "pending", None, self._clock())
        PERIODS_CLOSED.inc()
        LEDGER_HEAD.set(period)
        log.info("ledger period closed", extra={"event": "period_closed", "period": period,
                                                "leaves": len(pf.leaves), "header_hash": pf.header_hash})
        return pf

    async def _build(self, period: int) -> PeriodFile:
        window = self._timing.demand_window_periods
        async with self._db.read() as tx:
            leaves = [LedgerLeaf.model_validate_json(raw) for raw in await tx.leaves_in_period(period)]
            prev = ZERO_HASH if period <= self.first_period else await tx.header_hash(period - 1)
            available = await tx.available(period) or []
            demand_rows = await tx.demand_rows(period - window + 1, period)
            buyback_rows = await tx.all("SELECT block, idx, amount_rao FROM buybacks WHERE period=?", (period,))
            gamma_cum = int(await tx.get_meta(META_SPENT_CUM) or 0)
            gamma_block = int(await tx.get_meta(META_SPENT_BLOCK) or 0)
        if prev is None:
            raise PeriodBuildError(f"period {period - 1} has no header; cannot chain period {period}")
        demand, demand_window = _demand(demand_rows, period)
        buybacks = [BuybackRef(block=r["block"], extrinsic_index=r["idx"], amount_rao=r["amount_rao"])
                    for r in buyback_rows]
        return self._builder.build(period, leaves, prev, demand=demand, demand_window=demand_window,
                                   available=available, buybacks=buybacks, gamma_spent_cum=gamma_cum,
                                   gamma_block=gamma_block)

    # ------------------------------------------------------------------ commitments

    async def commit_pending(self) -> int:
        """Commit uncommitted periods oldest first, one per block. Returns how many were committed."""
        if self._clock() < self._commit_not_before_ms:
            return 0
        async with self._db.read() as tx:
            periods = await tx.uncommitted_periods()
            last_block = int(await tx.get_meta(META_LAST_COMMIT_BLOCK) or -1)
        done = 0
        for period in periods:
            head = await self._chain.current_block()
            if head < last_block + self._timing.commit_min_interval_blocks:
                break
            block = await self._commit(period)
            if block is None:
                break
            last_block = block
            done += 1
        return done

    async def _commit(self, period: int) -> int | None:
        async with self._db.read() as tx:
            header_hash = await tx.header_hash(period)
        assert header_hash is not None
        payload = commitment_payload(period, header_hash)
        owner = self._keys.owner
        current = await self._chain.get_commitment(self._settings.netuid, owner.hotkey_ss58)
        if current is not None and current.data == payload:
            block: int | None = current.block
            outcome = "found"
        else:
            result = await self._chain.commit(self._settings.netuid, payload, owner)
            if not result.success:
                COMMITS.inc(outcome="failed")
                log.warning("ledger commitment refused: %s", result.message,
                            extra={"event": "commit_failed", "period": period, "reason": result.message})
                async with self._db.transaction() as tx:
                    await tx.set_commitment(period, header_hash, "failed", None, self._clock())
                self._commit_not_before_ms = self._clock() + COMMIT_RETRY_MS
                return None
            block, outcome = result.block, "committed"
        async with self._db.transaction() as tx:
            await tx.set_commitment(period, header_hash, "committed", block, self._clock())
            await tx.set_meta(META_LAST_COMMIT_BLOCK, str(block if block is not None else 0))
        COMMITS.inc(outcome=outcome)
        log.info("ledger period committed", extra={"event": "period_committed", "period": period, "block": block})
        return block if block is not None else 0

    # ------------------------------------------------------------------ reads

    async def head(self) -> LedgerHead | None:
        """The latest closed period with its commitment state."""
        async with self._db.read() as tx:
            period = await tx.latest_period()
            if period is None:
                return None
            header_hash = await tx.header_hash(period)
            row = await tx.commitment(period)
        committed = row is not None and row["status"] == "committed"
        return LedgerHead(period=period, header_hash=header_hash, committed=committed,
                          committed_block=row["block"] if committed else None)

    async def period_file(self, period: int) -> PeriodFile | None:
        """The stored file of ``period`` with ``commit_block`` filled in once committed."""
        async with self._db.read() as tx:
            raw = await tx.period_file(period)
            row = await tx.commitment(period)
        if raw is None:
            return None
        pf = PeriodFile.model_validate_json(raw)
        if row is not None and row["status"] == "committed":
            pf = pf.model_copy(update={"commit_block": row["block"]})
        return pf

    async def available(self, period: int) -> list[str] | None:
        async with self._db.read() as tx:
            closed = await tx.period_file(period) is not None
            pubs = await tx.available(period)
        return sorted(pubs or []) if closed else None


def _demand(rows: list, period: int) -> tuple[dict[str, DemandStat], dict[str, DemandStat]]:
    """This period's and the window's distinct renters per class; a served renter never also counts as unmet."""
    served_p: dict[str, set[str]] = defaultdict(set)
    unmet_p: dict[str, set[str]] = defaultdict(set)
    served_w: dict[str, set[str]] = defaultdict(set)
    unmet_w: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        cls, renter, kind = row["demand_class"], row["renter"], row["kind"]
        (served_w if kind == "served" else unmet_w)[cls].add(renter)
        if row["period"] == period:
            (served_p if kind == "served" else unmet_p)[cls].add(renter)

    def stats(served: dict[str, set[str]], unmet: dict[str, set[str]]) -> dict[str, DemandStat]:
        return {cls: DemandStat(served_renters=len(served[cls]), unmet_renters=len(unmet[cls] - served[cls]))
                for cls in sorted(set(served) | set(unmet))}

    return stats(served_p, unmet_p), stats(served_w, unmet_w)
