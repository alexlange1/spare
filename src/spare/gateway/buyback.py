"""Buybacks of card revenue (D3, ARCHITECTURE §7 "Periods").

Every ``buyback_interval_periods`` closed periods the gateway buys back ``β_rail x revenue_rail`` for the card
rail (plus the fake rail on dev networks) since the last buyback: the micro-USD amount is converted to TAO at
the chain oracle price (``chain.tao_usd_uusd``; no price means skip and retry at the next close, revenue keeps
accumulating) and burned with ``chain.stake_burn`` signed by the buyback coldkey, ``hotkey_ss58`` = the owner
hotkey. The resulting ``(block, extrinsic_index)`` is listed in the header of the period it was recorded in.

Nothing burns twice: each run is persisted as ``pending`` with the head block before it is submitted. When a
submission fails with :class:`~spare.chain.adapter.ChainUnavailable` (the burn may or may not have landed),
the next attempt first scans ``chain.buyback_events`` from that block for a matching ``AddStakeBurn`` by the
buyback coldkey and adopts it; only if none appears within ``RESUBMIT_AFTER_BLOCKS`` is it submitted again.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from fractions import Fraction

from ..chain.adapter import ChainAdapter, ChainError, ChainUnavailable
from ..config import Settings
from ..obs import METRICS
from ..protocol.common import RAO_PER_TAO
from ..protocol.ledger import PeriodFile, Rail
from .db import Database
from .keys import GatewayKeys
from .util import Clock

log = logging.getLogger(__name__)

META_LAST_PERIOD = "buyback_last_period"
MIN_BURN_RAO = 2_000_000  # the chain's minimum stake (0.002 TAO)
RESUBMIT_AFTER_BLOCKS = 10

BUYBACKS = METRICS.counter("spare_gateway_buybacks_total", "Buyback runs.", ("outcome",))


class BuybackService:
    """Turns closed periods' card revenue into on-chain burns."""

    def __init__(self, settings: Settings, db: Database, chain: ChainAdapter, keys: GatewayKeys, clock: Clock,
                 *, first_period: Callable[[], int]) -> None:
        self._settings = settings
        self._db = db
        self._chain = chain
        self._keys = keys
        self._clock = clock
        self._first_period = first_period
        self._interval = settings.timing.buyback_interval_periods
        self._period_ms = settings.timing.ledger_period_ms
        rails = [Rail.CARD] + ([Rail.FAKE] if settings.is_dev_network else [])
        self._betas = {rail: Fraction(str(settings.economics.rails[rail.value].beta)) for rail in rails
                       if rail.value in settings.economics.rails}

    @property
    def enabled(self) -> bool:
        return self._keys.buyback is not None

    async def after_close(self, closed_period: int) -> None:
        """Hook for the ledger writer: run a buyback when it is due. Chain errors are logged, not raised."""
        if not self.enabled:
            return
        try:
            await self.step(closed_period)
        except ChainError as exc:
            log.warning("buyback deferred: %s", type(exc).__name__, extra={"event": "buyback_deferred"})

    async def step(self, closed_period: int) -> None:
        """Finish a pending run, or start one if ``buyback_interval_periods`` periods closed since the last."""
        async with self._db.read() as tx:
            pending = await tx.one("SELECT * FROM buyback_runs WHERE status='pending' ORDER BY last_period LIMIT 1")
            last = int(await tx.get_meta(META_LAST_PERIOD) or self._first_period() - 1)
        if pending is not None:
            await self._finish(pending)
            return
        if closed_period - last >= self._interval:
            await self._start(last + 1, closed_period)

    async def _start(self, first: int, last: int) -> None:
        revenue = await self._revenue(first, last)
        amount_uusd = int(sum((beta * revenue.get(rail.value, 0) for rail, beta in self._betas.items()), Fraction(0)))
        if amount_uusd <= 0:
            await self._advance(last)
            return
        price = await self._chain.tao_usd_uusd()
        if price is None or price <= 0:
            BUYBACKS.inc(outcome="no_price")
            log.warning("no TAO/USD price on chain; buyback skipped", extra={"event": "buyback_skipped",
                                                                             "period": last})
            return
        amount_rao = amount_uusd * RAO_PER_TAO // price
        if amount_rao < MIN_BURN_RAO:
            log.info("buyback below the minimum stake; accumulating", extra={"event": "buyback_small", "period": last})
            return
        head = await self._chain.current_block()
        async with self._db.transaction() as tx:
            await tx.execute(
                "INSERT INTO buyback_runs(last_period, first_period, revenue_json, amount_uusd, amount_rao, "
                "tao_usd_uusd, status, submit_block, updated_ms) VALUES(?, ?, ?, ?, ?, ?, 'pending', ?, ?) "
                "ON CONFLICT DO NOTHING",
                (last, first, json.dumps(revenue, sort_keys=True), amount_uusd, amount_rao, price, head,
                 self._clock()))
            row = await tx.one("SELECT * FROM buyback_runs WHERE last_period=?", (last,))
        await self._submit(row)

    async def _submit(self, run: object) -> None:
        assert self._keys.buyback is not None
        row = dict(run)  # type: ignore[call-overload]
        try:
            result = await self._chain.stake_burn(self._settings.netuid, row["amount_rao"], self._keys.buyback,
                                                  hotkey_ss58=self._keys.owner_hotkey)
        except ChainUnavailable:
            BUYBACKS.inc(outcome="unknown")
            log.warning("buyback submission outcome unknown; will reconcile", extra={"event": "buyback_unknown",
                                                                                    "period": row["last_period"]})
            return
        if not result.success or result.block is None or result.extrinsic_index is None:
            BUYBACKS.inc(outcome="failed")
            log.error("buyback refused: %s", result.message, extra={"event": "buyback_failed",
                                                                     "period": row["last_period"],
                                                                     "reason": result.message})
            async with self._db.transaction() as tx:
                await tx.execute("UPDATE buyback_runs SET status='failed', updated_ms=? WHERE last_period=?",
                                 (self._clock(), row["last_period"]))
            return
        await self._record(row, result.block, result.extrinsic_index)

    async def _finish(self, run: object) -> None:
        """Adopt the burn of a pending run if it landed, else resubmit once enough blocks passed."""
        row = dict(run)  # type: ignore[call-overload]
        head = await self._chain.current_block()
        events = await self._chain.buyback_events(self._settings.netuid, row["submit_block"], head)
        async with self._db.read() as tx:
            known = {(r[0], r[1]) for r in await tx.all("SELECT block, idx FROM buybacks")}
        for event in events:
            if (event.kind == "stake_burn" and event.signer_coldkey == self._keys.buyback_coldkey
                    and event.hotkey == self._keys.owner_hotkey and event.amount_rao == row["amount_rao"]
                    and (event.block, event.extrinsic_index) not in known):
                log.info("pending buyback found on chain", extra={"event": "buyback_reconciled",
                                                                  "period": row["last_period"]})
                await self._record(row, event.block, event.extrinsic_index)
                return
        if head >= row["submit_block"] + RESUBMIT_AFTER_BLOCKS:
            async with self._db.transaction() as tx:
                await tx.execute("UPDATE buyback_runs SET submit_block=?, updated_ms=? WHERE last_period=?",
                                 (head, self._clock(), row["last_period"]))
            row["submit_block"] = head
            await self._submit(row)

    async def _record(self, row: dict, block: int, index: int) -> None:
        period = self._clock() // self._period_ms
        async with self._db.transaction() as tx:
            await tx.execute("UPDATE buyback_runs SET status='done', block=?, extrinsic_index=?, updated_ms=? "
                             "WHERE last_period=?", (block, index, self._clock(), row["last_period"]))
            await tx.execute("INSERT INTO buybacks(block, idx, amount_rao, period, run_last_period) "
                             "VALUES(?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                             (block, index, row["amount_rao"], period, row["last_period"]))
            await tx.set_meta(META_LAST_PERIOD, str(row["last_period"]))
        BUYBACKS.inc(outcome="done")
        log.info("buyback burned", extra={"event": "buyback_done", "block": block, "amount_rao": row["amount_rao"],
                                          "period": row["last_period"]})

    async def _advance(self, last: int) -> None:
        async with self._db.transaction() as tx:
            await tx.set_meta(META_LAST_PERIOD, str(last))

    async def _revenue(self, first: int, last: int) -> dict[str, int]:
        totals: dict[str, int] = {}
        async with self._db.read() as tx:
            rows = await tx.all("SELECT file_json FROM period_headers WHERE period BETWEEN ? AND ?", (first, last))
        for row in rows:
            header = PeriodFile.model_validate_json(row[0]).header
            for rail, amount in header.revenue_uusd.items():
                totals[rail] = totals.get(rail, 0) + amount
        return totals
