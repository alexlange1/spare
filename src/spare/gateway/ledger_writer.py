"""The ledger writer (D4, ARCHITECTURE §7 "Periods"): period files, their on-chain commitments and the head.

* Availability is measured in time. Each tick credits the time since the previous tick, at most
  :data:`MAX_TICKS_CREDITED` tick intervals (so time the gateway was down is never credited), to the period's
  ``up_ms`` and the same to every phone admitted at that tick (its ``admitted_ms``). The counts are persisted, so a
  restart keeps them. :class:`~spare.gateway.leases.LeaseService` counts the leases that end on each phone.
* Period ``P`` closes at ``(P+1) * period + grace``: its leaves (``end_ms // period == P``), demand, buybacks
  recorded during ``P`` (each naming its miner and periods), the latest gamma reading, the cumulative gamma revenue,
  ``up_ms`` and the phones' entries (``available_root``) go into a header that chains to ``P-1`` by ``prev`` and is
  signed with the gateway key. Every period gets a header, also an empty one. After a restart, missed periods are
  closed oldest first. A period that cannot be built (it would not verify) stops the ledger: it is retried every
  tick and counted in ``spare_gateway_period_build_failures_total`` (alert on it).
* Nothing is credited to, and no lease ends in, a closed period: :meth:`LedgerWriter.min_open_ms` (the start of the
  oldest open period) is the floor of every lease end time, also when the wall clock steps back.
* The owner hotkey commits ``sp1|P|<header_hash>`` for the newest closed period, at most one per
  ``commit_min_interval_blocks``. The older periods still waiting are covered by its header's ``prev`` chain and are
  not committed one by one, so catching up after an outage takes a single commitment. A commitment already on chain
  (a crash after submitting) is recognised and not sent twice. A refused commitment is retried with exponential
  backoff, and after ``SpaceLimitExceeded`` (the hotkey's commitment space of the tempo is used up) not before the
  next tempo.
* A commitment counts from its inclusion, but is checked again once its block is final
  (:meth:`LedgerWriter.confirm_final`): its payload must be among the owner's commitments from that block to the
  finalized head. One a reorg dropped is marked ``retracted``, with the periods it covered, so they are committed
  again (``spare_gateway_commitments_total{outcome="retracted"}``).
"""

from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from collections.abc import Awaitable, Callable

from ..chain.adapter import ChainAdapter, ChainError, TxResult
from ..config import Settings
from ..ledger.errors import PeriodBuildError
from ..ledger.period import PeriodBuilder, verify_period_file
from ..obs import METRICS
from ..protocol.common import ZERO_HASH
from ..protocol.ledger import AvailableEntry, BuybackRef, DemandStat, LedgerLeaf, PeriodFile, commitment_payload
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
MAX_TICKS_CREDITED = 2  # one tick credits at most two tick intervals of time
COMMIT_RETRY_MS = 5_000  # doubles with each refused commitment
COMMIT_RETRY_MAX_MS = 60_000
SPACE_LIMIT_EXCEEDED = "SpaceLimitExceeded"
MAX_DEMAND_CLASSES = 256  # demand classes in a header's demand and demand_window each
COMMITTED = "committed"
COVERED = "covered"  # settled by a later period's commitment through the prev chain
RETRACTED = "retracted"  # included, then dropped by a reorg before it was final: committed again

PERIODS_CLOSED = METRICS.counter("spare_gateway_periods_closed_total", "Ledger periods closed.")
BUILD_FAILURES = METRICS.counter("spare_gateway_period_build_failures_total",
                                 "Attempts to close a ledger period whose file could not be built.")
COMMITS = METRICS.counter("spare_gateway_commitments_total", "Ledger commitments sent.", ("outcome",))
LEDGER_HEAD = METRICS.gauge("spare_gateway_ledger_head_period", "Latest closed ledger period.")

AfterClose = Callable[[int], Awaitable[None]]


class LedgerWriter:
    """Measures availability, closes periods, persists period files and commits them."""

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
        self._tick_s = min(TICK_MAX_S, self._period_ms / 8000)
        self._builder = PeriodBuilder(netuid=settings.netuid, period_ms=self._period_ms, signer=keys.signer)
        self._after_close: list[AfterClose] = []
        self._first_period: int | None = None
        self._next_close = 0
        self._last_tick_ms: int | None = None
        self._commit_failures = 0
        self._commit_not_before_ms = 0
        self._commit_not_before_block = 0
        self._final_block: int | None = None  # block of the newest commitment known to be final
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

    def min_open_ms(self) -> int:
        """Start of the oldest period that is not closed yet: no lease ends, and no time is credited, before it."""
        return self._next_close * self._period_ms

    async def start(self) -> None:
        """Fix the gateway's first ledger period (the one it first ran in) on the very first start."""
        now = self._clock()
        async with self._db.transaction() as tx:
            raw = await tx.get_meta(META_FIRST_PERIOD)
            if raw is None:
                raw = str(now // self._period_ms)
                await tx.set_meta(META_FIRST_PERIOD, raw)
                await tx.set_meta(META_NEXT_CLOSE, raw)
            next_close = await tx.get_meta(META_NEXT_CLOSE)
        self._first_period = int(raw)
        self._next_close = int(next_close or raw)

    # ------------------------------------------------------------------ loop

    async def run(self) -> None:
        """Measure, close and commit forever."""
        while True:
            await self.step()
            await asyncio.sleep(self._tick_s)

    async def step(self) -> None:
        """One tick: credit the time since the last tick, close due periods, commit the newest one."""
        await self.account()
        closed = await self.close_due()
        for period in closed:
            for callback in self._after_close:
                await callback(period)
        try:
            await self.commit_pending()
            await self.confirm_final()
        except ChainError as exc:
            log.warning("ledger commit deferred: %s", type(exc).__name__, extra={"event": "commit_deferred"})

    async def account(self) -> None:
        """Credit the time since the previous tick (at most :data:`MAX_TICKS_CREDITED` tick intervals, and only in
        open periods) to the gateway's ``up_ms`` and to every phone admitted now."""
        now = self._clock()
        last = self._last_tick_ms
        if last is not None and now <= last:
            return  # the clock went back: nothing is credited until it passes the last tick again
        self._last_tick_ms = now
        if last is None:
            return  # the first tick after a start: the time before it is downtime
        credit_ms = min(now - last, int(MAX_TICKS_CREDITED * self._tick_s * 1000))
        start = max(now - credit_ms, self.min_open_ms())
        if start >= now:
            return
        admitted = self._registry.available_set()
        async with self._db.transaction() as tx:
            for period, ms in _spans(start, now, self._period_ms):
                await tx.add_up_time(period, ms, admitted)

    async def close_due(self) -> list[int]:
        """Close every period whose close time has passed, oldest first. Returns the closed periods."""
        closed: list[int] = []
        while self.close_time_ms(self._next_close) <= self._clock():
            period = self._next_close
            await self.close_period(period)
            closed.append(period)
        self.caught_up = True
        return closed

    async def close_period(self, period: int) -> PeriodFile:
        """Build, check, persist and return the file of ``period`` (idempotent)."""
        async with self._db.read() as tx:
            existing = await tx.period_file(period)
        if existing is not None:
            self._next_close = max(self._next_close, period + 1)
            return PeriodFile.model_validate_json(existing)
        async with self._ledger_lock:  # no lease may end in the period while it closes
            try:
                pf, entries = await self._build(period)
                verdict, check = verify_period_file(pf, self._keys.gateway_key, pf.header.prev,
                                                    expected_period=period, expected_period_ms=self._period_ms,
                                                    expected_netuid=self._settings.netuid)
                if verdict is not PeriodVerdict.GOOD:
                    raise PeriodBuildError(f"own period file {period} does not verify: {check.problems}")
            except PeriodBuildError as exc:
                BUILD_FAILURES.inc()
                log.error("ledger period cannot be built: %s", str(exc)[:300],
                          extra={"event": "period_build_failed", "period": period})
                raise
            async with self._db.transaction() as tx:
                await tx.put_period(period, pf.header_hash, pf.model_dump_json(), self._clock())
                await tx.put_available_set(period, [e.entry for e in entries])
                await tx.forget_period_time(period)
                await tx.set_meta(META_NEXT_CLOSE, str(period + 1))
                await tx.set_commitment(period, pf.header_hash, "pending", None, self._clock())
            self._next_close = max(self._next_close, period + 1)
        PERIODS_CLOSED.inc()
        LEDGER_HEAD.set(period)
        log.info("ledger period closed", extra={"event": "period_closed", "period": period,
                                                "leaves": len(pf.leaves), "header_hash": pf.header_hash})
        return pf

    async def _build(self, period: int) -> tuple[PeriodFile, list[AvailableEntry]]:
        window = self._timing.demand_window_periods
        async with self._db.read() as tx:
            leaves = [LedgerLeaf.model_validate_json(raw) for raw in await tx.leaves_in_period(period)]
            prev_file = None if period <= self.first_period else await tx.period_file(period - 1)
            up_ms = await tx.up_time(period)
            phones = await tx.device_periods(period)
            demand_rows = await tx.demand_rows(period - window + 1, period)
            buyback_rows = await tx.all(
                "SELECT block, extrinsic_index, hotkey, amount_rao, first_period, run_last_period FROM buyback_burns "
                "WHERE period=? AND status='done' AND block IS NOT NULL", (period,))
            gamma_cum = int(await tx.get_meta(META_SPENT_CUM) or 0)
            gamma_block = int(await tx.get_meta(META_SPENT_BLOCK) or 0)
        if period > self.first_period and prev_file is None:
            raise PeriodBuildError(f"period {period - 1} has no header; cannot chain period {period}")
        before = PeriodFile.model_validate_json(prev_file) if prev_file is not None else None
        up_ms = min(up_ms, self._period_ms)  # a clock stepped back across a restart cannot stretch a period
        entries = [AvailableEntry(pub, min(admitted, up_ms), leases, failures)
                   for pub, admitted, leases, failures in phones]
        entries = [e for e in entries if e.admitted_ms or e.leases]
        demand, demand_window = _demand(demand_rows, period)
        buybacks = [BuybackRef(block=r["block"], extrinsic_index=r["extrinsic_index"], hotkey=r["hotkey"],
                               amount_rao=r["amount_rao"], first_period=r["first_period"],
                               last_period=r["run_last_period"]) for r in buyback_rows]
        pf = self._builder.build(
            period, leaves, ZERO_HASH if before is None else before.header_hash, demand=demand,
            demand_window=demand_window, available=entries, up_ms=up_ms, buybacks=buybacks,
            gamma_spent_cum_uusd=gamma_cum, gamma_block=gamma_block,
            prev_gamma_revenue_cum_uusd=0 if before is None else before.header.gamma_revenue_cum_uusd)
        return pf, entries

    # ------------------------------------------------------------------ commitments

    async def commit_pending(self) -> int:
        """Commit the newest closed period unless it is committed; the older periods still waiting are covered by
        its ``prev`` chain. Returns how many periods that settled (0 if no commitment was made)."""
        if self._clock() < self._commit_not_before_ms:
            return 0
        async with self._db.read() as tx:
            periods = await tx.uncommitted_periods()
            last_block = int(await tx.get_meta(META_LAST_COMMIT_BLOCK) or -1)
        if not periods:
            return 0
        head = await self._chain.current_block()
        if head < max(last_block + self._timing.commit_min_interval_blocks, self._commit_not_before_block):
            return 0
        newest, newest_hash = periods[-1]
        block = await self._commit(newest, newest_hash, head)
        if block is None:
            return 0
        covered = periods[:-1]
        if covered:
            async with self._db.transaction() as tx:
                for period, header_hash in covered:
                    await tx.set_commitment(period, header_hash, COVERED, block, self._clock())
            COMMITS.inc(len(covered), outcome=COVERED)
            log.info("older ledger periods covered by the newest commitment", extra={
                "event": "periods_covered", "period": newest, "count": len(covered), "block": block})
        return len(periods)

    async def _commit(self, period: int, header_hash: str, head: int) -> int | None:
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
                await self._back_off(result, head)
                return None
            block, outcome = result.block, COMMITTED
        self._commit_failures = 0
        async with self._db.transaction() as tx:
            await tx.set_commitment(period, header_hash, COMMITTED, block, self._clock())
            await tx.set_meta(META_LAST_COMMIT_BLOCK, str(block if block is not None else 0))
        COMMITS.inc(outcome=outcome)
        log.info("ledger period committed", extra={"event": "period_committed", "period": period, "block": block})
        return block if block is not None else 0

    async def confirm_final(self) -> bool | None:
        """Check the newest commitment once its block is final: True if its payload is on chain (from that block to
        the finalized head), False if a reorg dropped it (it is marked retracted, with the periods it covered, so
        :meth:`commit_pending` commits them again), None while it is not final yet or nothing is to be checked."""
        async with self._db.read() as tx:
            row = await tx.one("SELECT period, header_hash, block FROM commitments WHERE status=? "
                               "AND block IS NOT NULL ORDER BY period DESC LIMIT 1", (COMMITTED,))
        if row is None or row["block"] == self._final_block:
            return None
        block = int(row["block"])
        finalized = await self._chain.finalized_block()
        if finalized < block:
            return None
        payload = commitment_payload(int(row["period"]), str(row["header_hash"]))
        owner = self._keys.owner.hotkey_ss58
        found = [view for view in await self._chain.commitment_history(self._settings.netuid, owner, block, finalized)
                 if view.data == payload]
        async with self._db.transaction() as tx:
            if found:  # final; a reorg may have moved it to a later block
                await tx.execute("UPDATE commitments SET block=? WHERE block=? AND status IN (?, ?)",
                                 (found[0].block, block, COMMITTED, COVERED))
            else:
                await tx.execute("UPDATE commitments SET status=?, block=NULL, updated_ms=? WHERE block=? "
                                 "AND status IN (?, ?)", (RETRACTED, self._clock(), block, COMMITTED, COVERED))
        if found:
            self._final_block = found[0].block
            return True
        COMMITS.inc(outcome=RETRACTED)
        log.error("ledger commitment dropped by a reorg, committing again", extra={
            "event": "commit_retracted", "period": int(row["period"]), "block": block})
        return False

    async def _back_off(self, refused: TxResult, head: int) -> None:
        """No commitment before a doubling delay, and after ``SpaceLimitExceeded`` not before the next tempo (each
        refused commitment is an extrinsic that pays fees)."""
        self._commit_failures += 1
        delay = min(COMMIT_RETRY_MAX_MS, COMMIT_RETRY_MS << min(self._commit_failures - 1, 16))
        self._commit_not_before_ms = self._clock() + delay
        if refused.message == SPACE_LIMIT_EXCEEDED:
            tempo = (await self._chain.metagraph(self._settings.netuid)).tempo
            self._commit_not_before_block = (refused.block or head) + tempo + 1

    # ------------------------------------------------------------------ reads

    async def head(self) -> LedgerHead | None:
        """The latest closed period with its commitment state."""
        async with self._db.read() as tx:
            period = await tx.latest_period()
            if period is None:
                return None
            header_hash = await tx.header_hash(period)
            row = await tx.commitment(period)
        committed = row is not None and row["status"] in (COMMITTED, COVERED)
        return LedgerHead(period=period, header_hash=header_hash, committed=committed,
                          committed_block=row["block"] if committed else None)

    async def period_file(self, period: int) -> PeriodFile | None:
        """The stored file of ``period`` with ``commit_block`` (the commitment covering it) once committed."""
        async with self._db.read() as tx:
            raw = await tx.period_file(period)
            row = await tx.commitment(period)
        if raw is None:
            return None
        pf = PeriodFile.model_validate_json(raw)
        if row is not None and row["status"] in (COMMITTED, COVERED):
            pf = pf.model_copy(update={"commit_block": row["block"]})
        return pf

    async def available(self, period: int) -> list[str] | None:
        """The available-set entries rooted in a closed period's header (None while the period is open)."""
        async with self._db.read() as tx:
            return await tx.available_set(period)


def _spans(start_ms: int, end_ms: int, period_ms: int) -> list[tuple[int, int]]:
    """``(period, ms)`` for each ledger period the interval ``[start_ms, end_ms)`` overlaps."""
    spans: list[tuple[int, int]] = []
    at = start_ms
    while at < end_ms:
        period = at // period_ms
        stop = min(end_ms, (period + 1) * period_ms)
        spans.append((period, stop - at))
        at = stop
    return spans


def _demand(rows: list, period: int) -> tuple[dict[str, DemandStat], dict[str, DemandStat]]:
    """This period's and the window's distinct renters per class; a served renter never also counts as unmet. Each
    keeps the :data:`MAX_DEMAND_CLASSES` classes with the most distinct renters (ties by class name), so a header
    stays small whatever the demand table holds."""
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
        counted = {cls: DemandStat(served_renters=len(served[cls]), unmet_renters=len(unmet[cls] - served[cls]))
                   for cls in set(served) | set(unmet)}
        kept = sorted(counted, key=lambda c: (-counted[c].served_renters - counted[c].unmet_renters, c))
        return {cls: counted[cls] for cls in sorted(kept[:MAX_DEMAND_CLASSES])}

    return stats(served_p, unmet_p), stats(served_w, unmet_w)
