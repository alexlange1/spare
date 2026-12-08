"""Buybacks of card revenue, one burn per miner (D3, ARCHITECTURE §7 "Periods").

Every ``buyback_interval_periods`` closed periods a run turns each miner's GROSS positive card lease revenue (plus
the fake rail's on dev networks) in those periods into ``β_rail x revenue`` micro-USD owed to that miner's hotkey,
on top of what it was owed before, and remembers the oldest period that revenue came from (``since_period``). Refunds
never lower a burn: they come out of the owner's margin. A miner whose owed amount reaches the chain's minimum stake
at the run's TAO/USD price (``chain.tao_usd_uusd``; no price means skip and retry at the next close, revenue keeps
accumulating) gets one ``StakeBurn`` signed by the buyback coldkey with ``hotkey_ss58`` = its hotkey, covering the
periods from its ``since_period`` to the run's last period, so validators can attribute every burn to the miner and the
card leaves it was made for (lead decision N.5). Smaller amounts carry over to the next run, unless the oldest revenue
they hold would leave the validators' card window (the scoring window shifted back by
:func:`~spare.protocol.ledger.card_usage_delay`) before the next run's burn counts: then the minimum is burned now. A
located burn is listed, with its hotkey and its periods, in the header of the period it was recorded in.

Burns are sent one at a time by a supervised loop (:meth:`BuybackService.run`), never from the ledger's close hook.
Nothing burns twice: before it is submitted, a burn is persisted as ``pending`` with the head block and the buyback
coldkey's account nonce. Only a refusal that proves nothing burned (a failure in an included block, or one of
:data:`NOT_INCLUDED`) owes the amount again, with the periods it covered; the miner's later burns that are still
queued are owed again with it, so its next burn covers one unbroken range. When a submission's outcome is unknown
(:class:`~spare.chain.adapter.ChainUnavailable`, or any other failure), the loop looks for its ``AddStakeBurn`` in the
finalized blocks since, within seconds and so well inside the node's state window, and submits it again only once its
mortal era (``ERA_BLOCKS``) is finalized without it. If those blocks are already pruned, the nonce decides: a nonce
advanced by every nonce one burn uses (``chain.stake_burn_nonces``: two when MEV-shielded, the carrier and the burn)
means the burn was included (recorded without a location, with an alert: it is never sent twice); a nonce unchanged,
or advanced by a shielded burn's carrier alone, after the era means it never burned. The buyback coldkey must sign
nothing else.

A burn recorded at inclusion (the block the submission reported, which need not be final) is re-checked once that
block is final: if the block's events do not show it at the recorded place, a reorg dropped or moved it, and it goes
back to ``pending``, so the reconciliation finds it where it was included again or, once its era is over without it,
sends it again (``spare_gateway_buybacks_total{outcome="retracted"}``).
"""

from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from collections.abc import Callable
from fractions import Fraction
from typing import Any

from ..chain.adapter import BuybackEvent, ChainAdapter, ChainError, ChainUnavailable, StateUnavailable
from ..config import Settings
from ..obs import METRICS
from ..protocol.common import RAO_PER_TAO
from ..protocol.ledger import LeafKind, PeriodFile, Rail, card_usage_delay
from .db import Database, Tx
from .keys import GatewayKeys
from .util import Clock

log = logging.getLogger(__name__)

META_LAST_PERIOD = "buyback_last_period"
META_FINAL_BLOCK = "buyback_final_block"  # the burns recorded in blocks up to here were re-checked once final
MIN_BURN_RAO = 2_000_000  # the chain's minimum stake (0.002 TAO)
ERA_BLOCKS = 128  # the SDK's mortal era for extrinsics: an extrinsic not included within it never will be
RESUBMIT_AFTER_BLOCKS = ERA_BLOCKS + 8  # the era counts from the signing block, a little after submit_block

BUYBACKS = METRICS.counter("spare_gateway_buybacks_total", "Buyback burns by outcome.", ("outcome",))

# Refusals that prove a burn never burned when they come without a block: the shield's inner burn expired (checked
# against finalized state), and pool rejections of the extrinsic (era, signature, fees). Any other failure without a
# block may have landed.
NOT_INCLUDED = frozenset({"ShieldInnerExpired", "AncientBirthBlock", "BadProof", "Payment"})


class BuybackService:
    """Turns closed periods' card revenue into on-chain burns, one per miner hotkey."""

    def __init__(self, settings: Settings, db: Database, chain: ChainAdapter, keys: GatewayKeys, clock: Clock,
                 *, first_period: Callable[[], int], interval_s: float = 6.0) -> None:
        self._settings = settings
        self._db = db
        self._chain = chain
        self._keys = keys
        self._clock = clock
        self._first_period = first_period
        self._interval_s = interval_s
        timing = settings.timing
        self._every = timing.buyback_interval_periods
        # a card leaf of period p is scored up to the window whose card periods start at p: its last = p + this
        self._scored_until = card_usage_delay(self._every, timing.settlement_periods) + timing.window_periods - 1
        self._searched: dict[tuple[int, str], int] = {}  # pending burn -> last block searched for its event
        self._period_ms = settings.timing.ledger_period_ms
        rails = [Rail.CARD] + ([Rail.FAKE] if settings.is_dev_network else [])
        self._betas = {rail.value: Fraction(str(settings.economics.rails[rail.value].beta)) for rail in rails
                       if rail.value in settings.economics.rails}

    @property
    def enabled(self) -> bool:
        return self._keys.buyback is not None

    @property
    def _coldkey(self) -> str:
        assert self._keys.buyback is not None
        return self._keys.buyback.coldkey_ss58

    # ------------------------------------------------------------------ runs

    async def after_close(self, closed_period: int) -> None:
        """Hook for the ledger writer: plan a run when one is due. Chain errors are logged, not raised."""
        if not self.enabled:
            return
        try:
            await self.plan(closed_period)
        except ChainError as exc:
            log.warning("buyback deferred: %s", type(exc).__name__, extra={"event": "buyback_deferred"})

    async def plan(self, closed_period: int) -> None:
        """If ``buyback_interval_periods`` periods closed since the last run, queue one burn per miner owed enough."""
        async with self._db.read() as tx:
            last = int(await tx.get_meta(META_LAST_PERIOD) or self._first_period() - 1)
        if closed_period - last < self._every:
            return
        price = await self._chain.tao_usd_uusd()
        if price is None or price <= 0:
            BUYBACKS.inc(outcome="no_price")
            log.warning("no TAO/USD price on chain; buyback skipped", extra={"event": "buyback_skipped",
                                                                             "period": closed_period})
            return
        await self._queue(last + 1, closed_period, price)

    async def _queue(self, first: int, last: int, price: int) -> None:
        """One transaction: the revenue of ``[first, last]`` moves into queued burns, each covering its miner's periods
        from the oldest one it was owed for up to ``last``, and carried amounts."""
        async with self._db.transaction() as tx:
            owed = await self._owed(tx, first, last)
            await tx.execute("INSERT INTO buyback_runs(last_period, first_period, tao_usd_uusd, created_ms) "
                             "VALUES(?, ?, ?, ?)", (last, first, price, self._clock()))
            queued = 0
            for hotkey, (amount_uusd, since) in sorted(owed.items()):
                amount_rao = amount_uusd * RAO_PER_TAO // price
                if amount_rao < MIN_BURN_RAO and not self._expires(since, last):
                    await _set_owed(tx, hotkey, amount_uusd, since)
                    continue
                queued += 1
                await tx.execute(
                    "INSERT INTO buyback_burns(run_last_period, hotkey, first_period, amount_uusd, amount_rao, status, "
                    "updated_ms) VALUES(?, ?, ?, ?, ?, 'queued', ?)",
                    (last, hotkey, since, amount_uusd, max(amount_rao, MIN_BURN_RAO), self._clock()))
                await _set_owed(tx, hotkey, 0)
            await tx.set_meta(META_LAST_PERIOD, str(last))
        log.info("buyback run planned", extra={"event": "buyback_planned", "period": last, "count": queued})

    def _expires(self, since: int, last: int) -> bool:
        """Whether revenue of period ``since``, carried past the run ending at ``last``, would leave the card window
        before the next run's burn counts (it is listed in the header of the period after that run)."""
        return since + self._scored_until < last + self._every + 1

    async def _owed(self, tx: Tx, first: int, last: int) -> dict[str, tuple[int, int]]:
        """Per miner hotkey: what it was owed before plus β x its gross lease revenue in ``[first, last]``, and the
        oldest period that holds revenue of it."""
        revenue: dict[str, Fraction] = defaultdict(Fraction)
        since: dict[str, int] = {}
        for row in await tx.all("SELECT period, file_json FROM period_headers WHERE period BETWEEN ? AND ? "
                                "ORDER BY period", (first, last)):
            for leaf in PeriodFile.model_validate_json(row[1]).leaves:
                beta = self._betas.get(leaf.rail.value)
                if beta is not None and leaf.kind is LeafKind.LEASE and leaf.amount_uusd > 0:
                    revenue[leaf.miner_hotkey] += beta * leaf.amount_uusd
                    since.setdefault(leaf.miner_hotkey, int(row[0]))
        carried = {str(r[0]): (int(r[1]), r[2])
                   for r in await tx.all("SELECT hotkey, amount_uusd, since_period FROM buyback_owed")}
        owed: dict[str, tuple[int, int]] = {}
        for hotkey in sorted(set(revenue) | set(carried)):
            before, before_since = carried.get(hotkey, (0, None))
            amount = before + int(revenue.get(hotkey, 0))
            if amount > 0:
                oldest = [p for p in (before_since if before > 0 else None, since.get(hotkey)) if p is not None]
                owed[hotkey] = (amount, min(oldest, default=first))
        return owed

    # ------------------------------------------------------------------ burns

    async def run(self) -> None:
        """Send and reconcile burns forever (chain failures are logged and retried)."""
        while True:
            try:
                await self.step()
            except ChainError as exc:
                log.warning("buyback step deferred: %s", type(exc).__name__, extra={"event": "buyback_deferred"})
            await asyncio.sleep(self._interval_s)

    async def step(self) -> None:
        """Re-check the burns whose blocks became final; then settle the burn whose outcome is unknown, if any; else
        send the queued burns, oldest first, one at a time, until one's outcome is unknown or one is refused."""
        if not self.enabled:
            return
        await self._confirm_final()
        while True:
            async with self._db.read() as tx:
                pending = await tx.one("SELECT * FROM buyback_burns WHERE status='pending' "
                                       "ORDER BY run_last_period, hotkey LIMIT 1")
                queued = None if pending is not None else await tx.one(
                    "SELECT * FROM buyback_burns WHERE status='queued' ORDER BY run_last_period, hotkey LIMIT 1")
            if pending is not None:
                if not await self._reconcile(dict(pending)):
                    return
            elif queued is None or not await self._submit(dict(queued)):
                return

    async def _submit(self, burn: dict[str, Any]) -> bool:
        """Send one burn. Returns True if it landed (the next one may follow at once).

        Only a refusal that proves nothing burned owes the amount again: a failure in an included block (dispatch),
        or one of :data:`NOT_INCLUDED`. Any other failure, and a success that does not say where it was included,
        stays pending and is reconciled like a lost answer, so a burn that landed is never sent twice."""
        assert self._keys.buyback is not None
        head = await self._chain.current_block()
        nonce = await self._chain.account_nonce(self._coldkey)
        async with self._db.transaction() as tx:
            await tx.execute("UPDATE buyback_burns SET status='pending', submit_block=?, nonce=?, updated_ms=? "
                             "WHERE run_last_period=? AND hotkey=?",
                             (head, nonce, self._clock(), burn["run_last_period"], burn["hotkey"]))
        self._searched.pop((burn["run_last_period"], burn["hotkey"]), None)
        try:
            result = await self._chain.stake_burn(self._settings.netuid, burn["amount_rao"], self._keys.buyback,
                                                  hotkey_ss58=burn["hotkey"])
        except ChainUnavailable as exc:
            self._unknown(burn, str(exc))
            return False
        if result.success and result.block is not None and result.extrinsic_index is not None:
            await self._record(burn, result.block, result.extrinsic_index)
            return True
        if not result.success and (result.block is not None or result.message in NOT_INCLUDED):
            await self._refused(burn, result.message)
        else:
            self._unknown(burn, result.message)
        return False

    @staticmethod
    def _unknown(burn: dict[str, Any], reason: str) -> None:
        """A submission whose outcome is unknown: the burn stays pending and :meth:`_reconcile` settles it."""
        BUYBACKS.inc(outcome="unknown")
        log.warning("buyback submission outcome unknown; will reconcile", extra={
            "event": "buyback_unknown", "period": burn["run_last_period"], "miner_hotkey": burn["hotkey"],
            "reason": reason[:200]})

    async def _reconcile(self, burn: dict[str, Any]) -> bool:
        """Settle a burn whose submission outcome is unknown. Returns True once it is known to have landed.

        Only finalized blocks are searched (a reorg cannot hide the burn in a block searched before), each once."""
        key = (burn["run_last_period"], burn["hotkey"])
        submitted = burn["submit_block"]
        finalized = await self._chain.finalized_block()
        expired = finalized >= submitted + RESUBMIT_AFTER_BLOCKS
        start = self._searched.get(key, submitted - 1) + 1
        end = min(finalized, submitted + RESUBMIT_AFTER_BLOCKS)
        try:
            events = await self._chain.buyback_events(self._settings.netuid, start, end) if start <= end else []
        except StateUnavailable:
            return await self._settle_by_nonce(burn, expired)
        self._searched[key] = max(start - 1, end)
        async with self._db.read() as tx:
            known = {(r[0], r[1]) for r in await tx.all(
                "SELECT block, extrinsic_index FROM buyback_burns WHERE block IS NOT NULL")}
        for event in events:
            if self._is_burn(event, burn) and (event.block, event.extrinsic_index) not in known:
                log.info("pending buyback found on chain", extra={"event": "buyback_reconciled",
                                                                  "period": burn["run_last_period"]})
                await self._record(burn, event.block, event.extrinsic_index)
                return True
        if expired:  # the era is over and it is not on chain: it never will be
            return await self._submit(burn)
        return False

    async def _settle_by_nonce(self, burn: dict[str, Any], expired: bool) -> bool:
        """The blocks since the submission are pruned on this node: the buyback coldkey's nonce tells whether the
        burn was included (:meth:`_nonce_included`). Included means it is never sent again, even though its block is
        unknown. A shielded burn whose carrier alone landed (its inner burn expired) burned nothing: like a burn that
        never landed, it is sent again once its era is over."""
        if await self._nonce_included(burn):
            BUYBACKS.inc(outcome="unlocated")
            log.error("buyback included but not located (its blocks are pruned on this node); not resubmitted",
                      extra={"event": "buyback_unlocated", "period": burn["run_last_period"],
                             "miner_hotkey": burn["hotkey"], "amount_rao": burn["amount_rao"]})
            await self._record(burn, None, None)
            return True
        if expired:
            return await self._submit(burn)
        return False

    async def _nonce_included(self, burn: dict[str, Any]) -> bool:
        """Whether the buyback coldkey used every nonce the burn takes since its submission: one burn uses
        ``chain.stake_burn_nonces`` of them (two when MEV-shielded: the carrier, then the burn inside it), and the
        coldkey signs nothing else."""
        return await self._chain.account_nonce(self._coldkey) >= burn["nonce"] + self._chain.stake_burn_nonces

    async def _confirm_final(self) -> None:
        """Re-check the burns recorded in blocks that became final since the last check: one whose ``AddStakeBurn``
        is not at its recorded place in the finalized chain goes back to pending (its location is dropped)."""
        finalized = await self._chain.finalized_block()
        async with self._db.read() as tx:
            checked = int(await tx.get_meta(META_FINAL_BLOCK) or -1)
            if finalized <= checked:
                return
            burns = [dict(r) for r in await tx.all(
                "SELECT * FROM buyback_burns WHERE status='done' AND block > ? AND block <= ?", (checked, finalized))]
        dropped = [burn for burn in burns if not await self._final_at_record(burn)]
        async with self._db.transaction() as tx:
            for burn in dropped:
                await tx.execute("UPDATE buyback_burns SET status='pending', block=NULL, extrinsic_index=NULL, "
                                 "period=NULL, updated_ms=? WHERE run_last_period=? AND hotkey=?",
                                 (self._clock(), burn["run_last_period"], burn["hotkey"]))
            await tx.set_meta(META_FINAL_BLOCK, str(finalized))
        for burn in dropped:
            BUYBACKS.inc(outcome="retracted")
            log.error("buyback not in its finalized block (reorg); it is reconciled again", extra={
                "event": "buyback_retracted", "block": burn["block"], "period": burn["run_last_period"],
                "miner_hotkey": burn["hotkey"], "amount_rao": burn["amount_rao"]})

    async def _final_at_record(self, burn: dict[str, Any]) -> bool:
        """Whether the burn's event is at its recorded block and index (its block is final). On a node that pruned
        the block the buyback coldkey's nonce decides (:meth:`_nonce_included`)."""
        try:
            events = await self._chain.buyback_events(self._settings.netuid, burn["block"], burn["block"])
        except StateUnavailable:
            return await self._nonce_included(burn)
        return any(self._is_burn(event, burn) and event.extrinsic_index == burn["extrinsic_index"]
                   for event in events)

    def _is_burn(self, event: BuybackEvent, burn: dict[str, Any]) -> bool:
        return (event.kind == "stake_burn" and event.signer_coldkey == self._coldkey and event.hotkey == burn["hotkey"]
                and event.amount_rao == burn["amount_rao"])

    async def _record(self, burn: dict[str, Any], block: int | None, index: int | None) -> None:
        self._searched.pop((burn["run_last_period"], burn["hotkey"]), None)
        period = self._clock() // self._period_ms
        async with self._db.transaction() as tx:
            await tx.execute("UPDATE buyback_burns SET status='done', block=?, extrinsic_index=?, period=?, "
                             "updated_ms=? WHERE run_last_period=? AND hotkey=?",
                             (block, index, period, self._clock(), burn["run_last_period"], burn["hotkey"]))
        if block is not None:
            BUYBACKS.inc(outcome="done")
        log.info("buyback burned", extra={"event": "buyback_done", "block": block, "amount_rao": burn["amount_rao"],
                                          "period": burn["run_last_period"], "miner_hotkey": burn["hotkey"]})

    async def _refused(self, burn: dict[str, Any], reason: str) -> None:
        """A definite refusal: the amount goes back to what the miner is owed, for the next run, with the periods the
        burn covered. The miner's later burns that are still queued fail and are owed again with it: sent on their
        own they would leave the next burn a range with a hole, or one that overlaps theirs."""
        BUYBACKS.inc(outcome="failed")
        log.error("buyback refused: %s", reason, extra={"event": "buyback_failed", "reason": reason,
                                                         "period": burn["run_last_period"],
                                                         "miner_hotkey": burn["hotkey"]})
        hotkey, run = burn["hotkey"], burn["run_last_period"]
        async with self._db.transaction() as tx:
            queued = await tx.scalar("SELECT SUM(amount_uusd) FROM buyback_burns WHERE hotkey=? AND status='queued' "
                                     "AND run_last_period > ?", (hotkey, run), 0)
            await tx.execute("UPDATE buyback_burns SET status='failed', updated_ms=? WHERE hotkey=? AND "
                             "(run_last_period=? OR (status='queued' AND run_last_period > ?))",
                             (self._clock(), hotkey, run, run))
            owed = await tx.one("SELECT amount_uusd, since_period FROM buyback_owed WHERE hotkey=?", (hotkey,))
            carried, since = (int(owed[0]), owed[1]) if owed is not None else (0, None)
            await _set_owed(tx, hotkey, carried + burn["amount_uusd"] + int(queued),
                            burn["first_period"] if since is None else min(burn["first_period"], int(since)))


async def _set_owed(tx: Tx, hotkey: str, amount_uusd: int, since_period: int | None = None) -> None:
    """Record what ``hotkey`` is owed and the oldest period whose revenue that holds (none when nothing is owed)."""
    await tx.execute("INSERT INTO buyback_owed(hotkey, amount_uusd, since_period) VALUES(?, ?, ?) ON CONFLICT(hotkey) "
                     "DO UPDATE SET amount_uusd=excluded.amount_uusd, since_period=excluded.since_period",
                     (hotkey, amount_uusd, since_period if amount_uusd > 0 else None))
