"""Buybacks on the fake chain: one burn per miner end to end through closed periods, gross revenue and carried
amounts, and reconciliation that never burns twice (also when the node pruned the blocks of the submission)."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest

from spare.chain.adapter import ChainUnavailable, TxResult
from spare.chain.fake import FakeChain
from spare.chain.keys import KeyBundle, dev_bundle
from spare.config import Settings
from spare.gateway.buyback import BUYBACKS, META_LAST_PERIOD, MIN_BURN_RAO, RESUBMIT_AFTER_BLOCKS, BuybackService
from spare.gateway.db import Database
from spare.gateway.keys import GatewayKeys, load_keys
from spare.ledger.leaves import build_adjustment_leaf
from spare.ledger.period import PeriodBuilder
from spare.protocol.common import RAO_PER_TAO, ZERO_HASH
from spare.protocol.ledger import (
    AllocMode,
    BuybackRef,
    LeafKind,
    LedgerLeaf,
    PeriodFile,
    Rail,
    card_burn_span,
    card_usage_delay,
)
from spare.protocol.status import PeriodVerdict
from spare.scoring import PeriodLedger, UsageDevice, compute_usage
from spare.validator.runner import card_burns
from spare.validator.store import BuybackRow

from .env import DEV, OWNER_URI, EnvFactory, make_settings, phone, until

HEX = "ab" * 32
PRICE = 500_000_000  # $500 per TAO: 1 uusd = 2 rao
FIRST = 1_000


async def test_buyback_burns_fake_revenue_on_dev_networks(make_env: EnvFactory) -> None:
    env = await make_env()
    await env.chain.set_tao_usd(1_000)  # $0.001 per TAO, so a second of renting buys a visible burn
    await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"max_minutes": 1})).json()["lease_id"]
    await asyncio.sleep(0.8)
    leaf = (await client.delete(f"/v1/leases/{lid}")).json()["leaf"]
    assert leaf["amount_uusd"] > 0
    miner = env.miners[0].hotkey_ss58
    assert leaf["miner_hotkey"] == miner

    async def burned() -> Any:
        async with env.gw.db.read() as tx:
            return await tx.one("SELECT b.* FROM buyback_burns b JOIN buyback_runs r ON r.last_period = "
                                "b.run_last_period WHERE b.status='done' AND r.first_period <= ? AND "
                                "r.last_period >= ?", (leaf["period"], leaf["period"]))

    burn = await until(burned, within=12)
    events = [e for e in await env.chain.buyback_events(env.netuid, 0, await env.chain.current_block())
              if e.kind == "stake_burn" and e.signer_coldkey == env.gw.keys.buyback_coldkey]
    assert len(events) == 1
    event = events[0]
    assert event.hotkey == miner and (event.block, event.extrinsic_index) == (burn["block"], burn["extrinsic_index"])
    assert burn["hotkey"] == miner and burn["amount_uusd"] == int(Fraction(4, 5) * leaf["amount_uusd"])  # beta(fake)
    assert event.amount_rao == burn["amount_uusd"] * RAO_PER_TAO // 1_000 == burn["amount_rao"]
    # The burn is listed, with the miner and the periods it is for, in the header of the period it was recorded in.
    pf = await until(lambda: _period(client, burn["period"]), within=8)
    assert [(b.block, b.extrinsic_index, b.hotkey, b.amount_rao, b.first_period, b.last_period)
            for b in pf.header.buybacks] == [(event.block, event.extrinsic_index, miner, event.amount_rao,
                                              leaf["period"], burn["run_last_period"])]


async def _period(client: Any, period: int) -> PeriodFile | None:
    response = await client.get(f"/v1/ledger/periods/{period}")
    return PeriodFile.model_validate(response.json()) if response.status_code == 200 else None


# ---------------------------------------------------------------------------------------------- one service


def card_leaf(n: int, period: int, period_ms: int, miner: str, amount: int) -> LedgerLeaf:
    """A one-second card lease of ``miner`` worth ``amount`` uusd that ended in ``period``."""
    start = period * period_ms
    return LedgerLeaf(kind=LeafKind.LEASE, lease_id=f"ls_{n:024x}", period=period, miner_hotkey=miner,
                      device_pub=HEX, renter=HEX, rail=Rail.CARD, payment_ref=HEX, price_uusd_per_min=amount * 60,
                      billed_ms=1_000, amount_uusd=amount, demand_class="pixel-8a", start_ms=start,
                      end_ms=start + 1_000, receipts_root=HEX, receipt_count=0, gateway_nonce=HEX,
                      alloc=AllocMode.FILTER, candidate_count=0, candidates_root=HEX)


@dataclass
class Rig:
    chain: FakeChain
    settings: Settings
    keys: GatewayKeys
    db: Database
    netuid: int
    miners: list[KeyBundle]
    prev: str = ZERO_HASH
    next_period: int = FIRST

    def service(self, chain: Any = None) -> BuybackService:
        return BuybackService(self.settings, self.db, chain or self.chain, self.keys, lambda: 0,
                              first_period=lambda: FIRST)

    async def close(self, leaves: list[LedgerLeaf]) -> int:
        """Store the next period's file with ``leaves``; returns the period."""
        period = self.next_period
        period_ms = self.settings.timing.ledger_period_ms
        pf = PeriodBuilder(netuid=self.netuid, period_ms=period_ms, signer=self.keys.signer).build(
            period, leaves, self.prev)
        async with self.db.transaction() as tx:
            await tx.put_period(period, pf.header_hash, pf.model_dump_json(), 0)
        self.prev, self.next_period = pf.header_hash, period + 1
        return period

    def leaf(self, n: int, miner: int, amount: int) -> LedgerLeaf:
        return card_leaf(n, self.next_period, self.settings.timing.ledger_period_ms, self.miners[miner].hotkey_ss58,
                         amount)

    async def burns(self) -> list[Any]:
        """Every stake burn on chain (state pruning is switched off to read them all)."""
        await self.chain.set_state_pruning(None)
        head = await self.chain.current_block()
        return [e for e in await self.chain.buyback_events(self.netuid, 0, head) if e.kind == "stake_burn"]

    async def rows(self) -> list[Any]:
        async with self.db.read() as tx:
            return [dict(r) for r in await tx.all("SELECT * FROM buyback_burns ORDER BY run_last_period, hotkey")]


@contextlib.asynccontextmanager
async def _rig(tmp_path: Path, timing: dict[str, float] | None = None) -> AsyncIterator[Rig]:
    chain = FakeChain()  # instant seal
    owner = dev_bundle(OWNER_URI, OWNER_URI, DEV)
    await chain.fund(owner.coldkey_ss58, 2_000 * RAO_PER_TAO)
    netuid = await chain.ensure_subnet(owner)
    miners = [dev_bundle(f"//Spare/MinerCold/{i}", f"//Spare/Miner/{i}", DEV) for i in range(3)]
    for miner in miners:
        await chain.fund(miner.coldkey_ss58, 10 * RAO_PER_TAO)
        await chain.register(netuid, miner)
    settings = make_settings(tmp_path / "data", 1, timing=timing)
    keys = load_keys(settings)
    await chain.fund(keys.buyback_coldkey or "", 1_000 * RAO_PER_TAO)
    await chain.set_tao_usd(PRICE)
    db = Database(tmp_path / "buyback.sqlite3")
    await db.open()
    try:
        yield Rig(chain, settings, keys, db, netuid, miners)
    finally:
        await db.close()


@pytest.fixture
async def rig(tmp_path: Path) -> AsyncIterator[Rig]:
    async with _rig(tmp_path) as made:
        yield made


async def test_one_burn_per_miner_for_gross_revenue(rig: Rig) -> None:
    """Every miner's own revenue is burned naming its hotkey. A refund in the run's periods does not lower the burn
    (buybacks burn gross lease revenue: refunds come out of the owner's margin), and a miner owed less than the
    chain's minimum stake waits for the next run."""
    tiny = MIN_BURN_RAO // 2 // 2 * 5 // 4  # β x tiny uusd is worth half the minimum stake at $500 per TAO
    lease = rig.leaf(1, 0, 10_000_000)
    await rig.close([lease, rig.leaf(2, 1, 4_000_000), rig.leaf(3, 2, tiny)])
    refund = build_adjustment_leaf(lease, period=FIRST + 1, adj_seq=1, amount_uusd=-6_000_000)
    last = await rig.close([refund, rig.leaf(4, 1, 1_000_000)])
    service = rig.service()
    await service.plan(last)
    await service.step()
    burns = {e.hotkey: e.amount_rao for e in await rig.burns()}
    assert burns == {rig.miners[0].hotkey_ss58: 8_000_000 * 2, rig.miners[1].hotkey_ss58: 4_000_000 * 2}
    rows = await rig.rows()
    assert [(r["hotkey"], r["status"]) for r in rows] == sorted((m.hotkey_ss58, "done") for m in rig.miners[:2])
    assert {r["hotkey"]: (r["first_period"], r["run_last_period"]) for r in rows} == {
        rig.miners[0].hotkey_ss58: (FIRST, last), rig.miners[1].hotkey_ss58: (FIRST, last)}
    async with rig.db.read() as tx:
        owed = {r[0]: (r[1], r[2]) for r in await tx.all("SELECT hotkey, amount_uusd, since_period FROM buyback_owed")}
        assert await tx.get_meta(META_LAST_PERIOD) == str(last)
    assert owed[rig.miners[2].hotkey_ss58] == (tiny * 4 // 5, FIRST) and owed[rig.miners[0].hotkey_ss58] == (0, None)

    # the next run adds the carried amount: now above the minimum, and the burn covers the carried period too
    nxt = await rig.close([rig.leaf(5, 2, tiny)])
    nxt = await rig.close([])
    await service.plan(nxt)
    await service.step()
    assert {e.hotkey: e.amount_rao for e in (await rig.burns())[2:]} == {
        rig.miners[2].hotkey_ss58: 2 * (tiny * 4 // 5) * 2}
    assert [(r["hotkey"], r["first_period"], r["run_last_period"]) for r in await rig.rows()
            if r["run_last_period"] == nxt] == [(rig.miners[2].hotkey_ss58, FIRST, nxt)]


async def test_carried_revenue_is_burned_before_it_leaves_the_card_window(rig: Rig) -> None:
    """ECO2-3 (lead decision N.5): revenue below the chain's minimum burn is carried to later runs, but only while the
    next run's burn still counts in a window that pays it (the test profile pays a card leaf of period p in the windows
    ending at p + 4 .. p + 8, and a run's burn counts from the period after the run). Before it would leave the card
    window it is burned at the minimum, covering every period it came from."""
    tiny = MIN_BURN_RAO // 2 // 4  # β x tiny uusd is worth a fifth of the minimum stake at $500 per TAO
    service = rig.service()
    await rig.close([rig.leaf(1, 0, tiny)])
    for run_last in (FIRST + 1, FIRST + 3, FIRST + 5, FIRST + 7):  # a run every 2 periods
        while rig.next_period <= run_last:
            await rig.close([])
        await service.plan(run_last)
        await service.step()
        assert bool(await rig.burns()) == (run_last == FIRST + 7), run_last  # the next run's burn would count at 1010
    [row] = await rig.rows()
    assert (row["hotkey"], row["first_period"], row["run_last_period"]) == (rig.miners[0].hotkey_ss58, FIRST,
                                                                            FIRST + 7)
    assert (row["amount_uusd"], row["amount_rao"]) == (tiny * 4 // 5, MIN_BURN_RAO)  # the minimum, for what it owed
    assert [e.amount_rao for e in await rig.burns()] == [MIN_BURN_RAO]


async def test_no_price_means_no_run(rig: Rig) -> None:
    await rig.chain.set_tao_usd(None)
    last = await rig.close([rig.leaf(1, 0, 10_000_000)])
    last = await rig.close([])
    service = rig.service()
    await service.plan(last)
    await service.step()
    async with rig.db.read() as tx:
        assert await tx.scalar("SELECT COUNT(*) FROM buyback_runs") == 0
        assert await tx.get_meta(META_LAST_PERIOD) is None  # the revenue keeps accumulating


class LossyChain:
    """A FakeChain whose stake_burn lands on chain but whose answer is lost (``ChainUnavailable``)."""

    def __init__(self, inner: FakeChain, *, lands: bool = True) -> None:
        self.inner = inner
        self.lands = lands
        self.lose = 1  # answers still to lose
        self.searched: list[tuple[int, int]] = []

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    async def buyback_events(self, netuid: int, from_block: int, to_block: int) -> list[Any]:
        self.searched.append((from_block, to_block))
        return await self.inner.buyback_events(netuid, from_block, to_block)

    async def stake_burn(self, netuid: int, amount_rao: int, signer: KeyBundle, **kw: Any) -> TxResult:
        if self.lose and not self.lands:
            self.lose -= 1
            raise ChainUnavailable("connection reset before the extrinsic reached a node")
        result = await self.inner.stake_burn(netuid, amount_rao, signer, **kw)
        if self.lose:
            self.lose -= 1
            raise ChainUnavailable("connection reset after submission")
        return result


async def _one_pending_burn(rig: Rig, chain: LossyChain) -> BuybackService:
    last = await rig.close([rig.leaf(1, 0, 10_000_000)])
    last = await rig.close([])
    service = rig.service(chain)
    await service.plan(last)
    await service.step()
    assert [r["status"] for r in await rig.rows()] == ["pending"]
    return service


async def test_an_unknown_outcome_is_found_on_chain_and_never_burned_twice(rig: Rig) -> None:
    lossy = LossyChain(rig.chain)
    service = await _one_pending_burn(rig, lossy)
    await rig.chain.mine(3)
    await service.step()  # a few blocks later: found among the events, adopted
    events = await rig.burns()
    rows = await rig.rows()
    assert len(events) == 1 and rows[0]["status"] == "done"
    assert (rows[0]["block"], rows[0]["extrinsic_index"]) == (events[0].block, events[0].extrinsic_index)
    await rig.chain.mine(RESUBMIT_AFTER_BLOCKS + 5)
    await service.step()
    assert len(await rig.burns()) == 1


async def test_pruned_blocks_are_settled_by_the_nonce(rig: Rig) -> None:
    """The node keeps 256 blocks and the gateway reconciles only 300 blocks later: the events are gone, but the
    buyback coldkey's nonce shows the burn was included, so it is never sent again and later runs proceed."""
    lossy = LossyChain(rig.chain)
    service = await _one_pending_burn(rig, lossy)
    await rig.chain.set_state_pruning(256)
    await rig.chain.mine(300)
    await service.step()
    rows = await rig.rows()
    assert rows[0]["status"] == "done" and rows[0]["block"] is None  # included, not located
    assert len(await rig.burns()) == 1
    nxt = await rig.close([rig.leaf(2, 1, 5_000_000)])
    nxt = await rig.close([])
    await service.plan(nxt)
    await service.step()
    assert [e.hotkey for e in await rig.burns()] == [rig.miners[0].hotkey_ss58, rig.miners[1].hotkey_ss58]


async def test_a_burn_that_never_landed_is_sent_again_after_its_era(rig: Rig) -> None:
    dropped = LossyChain(rig.chain, lands=False)
    service = await _one_pending_burn(rig, dropped)
    for _ in range(3):
        await rig.chain.mine(5)
        await service.step()  # not on chain, but it could still be included: wait
    assert [r["status"] for r in await rig.rows()] == ["pending"] and await rig.burns() == []
    await rig.chain.mine(RESUBMIT_AFTER_BLOCKS)
    await service.step()
    assert [r["status"] for r in await rig.rows()] == ["done"] and len(await rig.burns()) == 1
    searched = sorted(dropped.searched)  # finalized blocks only, each block once
    assert all(a[1] < b[0] for a, b in zip(searched, searched[1:], strict=False))


async def test_a_never_included_burn_with_pruned_blocks_is_sent_again(rig: Rig) -> None:
    """The events are pruned, the nonce is unchanged and the era is over: it can never be included, so it is
    sent again."""
    dropped = LossyChain(rig.chain, lands=False)
    service = await _one_pending_burn(rig, dropped)
    await rig.chain.set_state_pruning(64)
    await rig.chain.mine(RESUBMIT_AFTER_BLOCKS + 3)  # the era is finalized (finality lags two blocks)
    await service.step()
    assert [r["status"] for r in await rig.rows()] == ["done"] and len(await rig.burns()) == 1


class ReorgChain(LossyChain):
    """A FakeChain whose next stake burn is reported included in a block that a reorg then replaced: the burn never
    lands (``lands=False``), or it landed in the next block instead (``lands=True``)."""

    async def stake_burn(self, netuid: int, amount_rao: int, signer: KeyBundle, **kw: Any) -> TxResult:
        if not self.lose:
            return await self.inner.stake_burn(netuid, amount_rao, signer, **kw)
        self.lose -= 1
        if not self.lands:
            return TxResult(True, block=await self.inner.current_block(), extrinsic_index=1)
        landed = await self.inner.stake_burn(netuid, amount_rao, signer, **kw)
        assert landed.block is not None
        return TxResult(True, block=landed.block - 1, extrinsic_index=1)


async def _one_burn_reported_included(rig: Rig, chain: ReorgChain) -> BuybackService:
    last = await rig.close([rig.leaf(1, 0, 10_000_000)])
    last = await rig.close([])
    service = rig.service(chain)
    await service.plan(last)
    await service.step()
    assert [r["status"] for r in await rig.rows()] == ["done"]  # its block is not final yet
    return service


async def test_a_burn_a_reorg_dropped_goes_back_to_pending_and_is_sent_again(rig: Rig) -> None:
    """G.2: a burn recorded at inclusion is re-checked once its block is final. Not there: it goes back to pending
    (its location is dropped, so no header lists it), and once its era is over without it, it is sent again."""
    service = await _one_burn_reported_included(rig, ReorgChain(rig.chain, lands=False))
    assert await rig.burns() == []
    retracted = BUYBACKS.value(outcome="retracted")
    await rig.chain.mine(3)  # its block is final
    await service.step()
    [row] = await rig.rows()
    assert (row["status"], row["block"], row["extrinsic_index"], row["period"]) == ("pending", None, None, None)
    assert BUYBACKS.value(outcome="retracted") == retracted + 1
    await rig.chain.mine(RESUBMIT_AFTER_BLOCKS)
    await service.step()
    [event] = await rig.burns()
    [row] = await rig.rows()
    assert row["status"] == "done" and (row["block"], row["extrinsic_index"]) == (event.block, event.extrinsic_index)
    await rig.chain.mine(3)
    await service.step()  # the burn sent again is in its finalized block: it stays done
    assert [r["status"] for r in await rig.rows()] == ["done"] and len(await rig.burns()) == 1
    assert BUYBACKS.value(outcome="retracted") == retracted + 1


async def test_a_burn_a_reorg_moved_is_found_where_it_landed_and_never_sent_twice(rig: Rig) -> None:
    service = await _one_burn_reported_included(rig, ReorgChain(rig.chain, lands=True))
    [event] = await rig.burns()
    [row] = await rig.rows()
    assert row["block"] == event.block - 1  # recorded where the submission said, not where it is
    await rig.chain.mine(3)
    await service.step()  # back to pending at finality, found at once among the finalized blocks
    [row] = await rig.rows()
    assert row["status"] == "done" and (row["block"], row["extrinsic_index"]) == (event.block, event.extrinsic_index)
    await rig.chain.mine(RESUBMIT_AFTER_BLOCKS + 5)
    await service.step()
    assert len(await rig.burns()) == 1 and [r["status"] for r in await rig.rows()] == ["done"]


class RefusingChain(LossyChain):
    """A FakeChain that refuses the next stake burn: in its block (as on a drained buyback coldkey), or with a refusal
    that proves it was never included."""

    def __init__(self, inner: FakeChain, *, message: str, in_block: bool) -> None:
        super().__init__(inner)
        self.message = message
        self.in_block = in_block

    async def stake_burn(self, netuid: int, amount_rao: int, signer: KeyBundle, **kw: Any) -> TxResult:
        if self.lose:
            self.lose -= 1
            if self.in_block:
                return TxResult(False, block=await self.inner.current_block(), extrinsic_index=1, message=self.message)
            return TxResult(False, message=self.message)
        return await self.inner.stake_burn(netuid, amount_rao, signer, **kw)


@pytest.mark.parametrize(("message", "in_block"), [("NotEnoughBalanceToStake", True), ("ShieldInnerExpired", False),
                                                   ("AncientBirthBlock", False)])
async def test_a_refused_burn_is_owed_again(rig: Rig, message: str, in_block: bool) -> None:
    """A refused burn's amount is owed again with the periods it covered, so the next burn covers them too: a failure
    in a block, or a refusal that proves it never reached one."""
    last = await rig.close([rig.leaf(1, 0, 10_000_000)])
    last = await rig.close([])
    service = rig.service(RefusingChain(rig.chain, message=message, in_block=in_block))
    await service.plan(last)
    await service.step()
    assert [r["status"] for r in await rig.rows()] == ["failed"]
    async with rig.db.read() as tx:
        assert tuple(await tx.one("SELECT amount_uusd, since_period FROM buyback_owed WHERE hotkey=?",
                                  (rig.miners[0].hotkey_ss58,))) == (8_000_000, FIRST)
    nxt = await rig.close([])
    nxt = await rig.close([])
    await service.plan(nxt)
    await service.step()
    assert [(e.hotkey, e.amount_rao) for e in await rig.burns()] == [(rig.miners[0].hotkey_ss58, 16_000_000)]
    assert [(r["status"], r["first_period"], r["run_last_period"]) for r in await rig.rows()] == [
        ("failed", FIRST, last), ("done", FIRST, nxt)]


async def test_a_burn_refused_behind_a_queued_one_keeps_its_periods(rig: Rig) -> None:
    """R4 E4: burn B1 (periods 1000-1001) is refused while the next run's burn B2 (1002-1003) of the same miner is
    queued. B1's amount used to be owed again without its periods (B2 hid B1's refusal), so the next burn covered
    only later periods and validators paid the lease of period 1000 nothing. B2 is owed again together with B1 now,
    and the next run burns both amounts for one range from period 1000 on: both leases are paid in full."""
    hotkey = rig.miners[0].hotkey_ss58
    leaves = {FIRST: rig.leaf(1, 0, 10_000_000)}
    await rig.close([leaves[FIRST]])
    run1 = await rig.close([])
    service = rig.service(RefusingChain(rig.chain, message="NotEnoughBalanceToStake", in_block=True))
    await service.plan(run1)  # B1 is queued; the loop has not sent it yet
    leaves[FIRST + 2] = rig.leaf(2, 0, 10_000_000)
    await rig.close([leaves[FIRST + 2]])
    run2 = await rig.close([])
    await service.plan(run2)  # B2 is queued behind it
    await service.step()  # B1 is refused
    await service.step()
    assert [(r["status"], r["first_period"], r["run_last_period"]) for r in await rig.rows()] == [
        ("failed", FIRST, run1), ("failed", FIRST + 2, run2)]
    assert await rig.burns() == []
    async with rig.db.read() as tx:
        assert tuple(await tx.one("SELECT amount_uusd, since_period FROM buyback_owed WHERE hotkey=?",
                                  (hotkey,))) == (16_000_000, FIRST)
    await rig.close([])
    run3 = await rig.close([])
    await service.plan(run3)
    await service.step()
    rows = await rig.rows()
    assert [(r["status"], r["first_period"], r["run_last_period"], r["amount_uusd"]) for r in rows[2:]] == [
        ("done", FIRST, run3, 16_000_000)]
    events = await rig.burns()
    assert [(e.hotkey, e.amount_rao) for e in events] == [(hotkey, 32_000_000)]
    # what validators make of it: the one burn covers both leases
    timing = rig.settings.timing
    listed = [BuybackRef(block=r["block"], extrinsic_index=r["extrinsic_index"], hotkey=hotkey,
                         amount_rao=r["amount_rao"], first_period=r["first_period"],
                         last_period=r["run_last_period"]) for r in rows if r["status"] == "done"]
    burns = card_burns(
        listed, {(e.block, e.extrinsic_index): BuybackRow(e.block, e.extrinsic_index, e.kind, e.signer_coldkey,
                                                          e.hotkey, e.amount_rao) for e in events},
        first_period=FIRST, last_period=run3, known_from=FIRST, tao_usd=PRICE,
        span=card_burn_span(timing.buyback_interval_periods, timing.settlement_periods, timing.window_periods),
        revenue=lambda key, p: leaves[p].amount_uusd if p in leaves and key == hotkey else 0)
    card = [PeriodLedger(p, PeriodVerdict.GOOD, (leaves[p],) if p in leaves else ()) for p in range(FIRST, run3 + 1)]
    usage = compute_usage(periods=[], card_periods=card, devices={HEX: UsageDevice(1, hotkey, "pixel-8a")}, dw={},
                          burns=[], card_burns=burns, debts_uusd={}, economics=rig.settings.economics,
                          dev_network=False, emission_rao=10**18, tao_usd_uusd=PRICE, gateway_fraud=False)
    assert usage.alloc_rao[1] * PRICE / RAO_PER_TAO == Fraction(19, 25) * 20_000_000


class UnprovenFailureChain(LossyChain):
    """A FakeChain whose next stake burn lands, but whose answer is a failure that proves nothing (the SDK lost track of
    a shielded burn's inner extrinsic after its carrier was included, and no adapter mapped it)."""

    async def stake_burn(self, netuid: int, amount_rao: int, signer: KeyBundle, **kw: Any) -> TxResult:
        result = await self.inner.stake_burn(netuid, amount_rao, signer, **kw)
        if not self.lose:
            return result
        self.lose -= 1
        return TxResult(False, message="could not determine whether the shielded inner transaction expired")


async def test_a_failure_that_proves_nothing_is_reconciled_and_never_burned_twice(rig: Rig) -> None:
    """ROB2-3: only a refusal that proves nothing burned owes the amount again. A failure without a block or a known
    refusal stays pending, the reconciliation adopts the burn that landed, and the next run burns nothing again."""
    service = await _one_pending_burn(rig, UnprovenFailureChain(rig.chain))
    await rig.chain.mine(3)
    await service.step()
    [event] = await rig.burns()
    [row] = await rig.rows()
    assert row["status"] == "done" and (row["block"], row["extrinsic_index"]) == (event.block, event.extrinsic_index)
    nxt = await rig.close([])
    nxt = await rig.close([])
    await service.plan(nxt)
    await service.step()
    assert len(await rig.burns()) == 1
    async with rig.db.read() as tx:
        assert await tx.scalar("SELECT COALESCE(SUM(amount_uusd), 0) FROM buyback_owed") == 0


class ShieldedChain(LossyChain):
    """A FakeChain that MEV-shields its stake burns as the real chain does: a burn uses two of the buyback coldkey's
    nonces, its carrier's (an included extrinsic that burns nothing) and its own. The first answer is lost, and with
    ``inner_lands`` False only that first burn's carrier landed (its inner burn expired)."""

    stake_burn_nonces = 2

    def __init__(self, inner: FakeChain, *, inner_lands: bool) -> None:
        super().__init__(inner)
        self.inner_lands = inner_lands

    async def stake_burn(self, netuid: int, amount_rao: int, signer: KeyBundle, **kw: Any) -> TxResult:
        carrier = await self.inner.stake_burn(netuid, 1, signer, **kw)  # below the minimum stake: burns nothing
        assert not carrier.success
        if self.lose and not self.inner_lands:
            self.lose -= 1
            raise ChainUnavailable("connection lost after the carrier was included")
        return await super().stake_burn(netuid, amount_rao, signer, **kw)


@pytest.mark.parametrize("inner_lands", [False, True])
async def test_a_shielded_burn_settled_by_the_nonce_needs_both_of_its_nonces(rig: Rig, inner_lands: bool) -> None:
    """robustness NEW-2: on pruned blocks the nonce decides, and a shielded burn uses two. Its carrier alone (the inner
    burn expired) advanced the nonce by one and burned nothing: the burn is sent again after its era, once. A burn
    that ran advanced it by two: recorded unlocated, never sent again."""
    service = await _one_pending_burn(rig, ShieldedChain(rig.chain, inner_lands=inner_lands))
    await rig.chain.set_state_pruning(256)
    await rig.chain.mine(300)
    await service.step()
    [row] = await rig.rows()
    [event] = await rig.burns()
    assert row["status"] == "done"
    if inner_lands:
        assert row["block"] is None  # included, not located
    else:
        assert (row["block"], row["extrinsic_index"]) == (event.block, event.extrinsic_index)


# ---------------------------------------------------------------------------------------------- what miners are paid


PROD_RUNS = {"window_periods": 24, "buyback_interval_periods": 24, "settlement_periods": 2}  # the prod profile's


async def _pay_fraction(rig: Rig, revenue: dict[int, int]) -> Fraction:
    """Miner 0 earns ``revenue`` (period offset from FIRST -> one card lease worth that many uusd). The real
    BuybackService plans and sends the burns after every close; each is listed in the header of the period after its
    run. Every window that pays one of the leaves is then scored as validators do (validator.runner.card_burns over
    the listings up to its last period, then the usage pay), and its pay counts for one period of the window (one
    weight set per period). Returns what the miner was paid over κ × β × its revenue."""
    timing = rig.settings.timing
    width = timing.window_periods
    delay = card_usage_delay(timing.buyback_interval_periods, timing.settlement_periods)
    span = card_burn_span(timing.buyback_interval_periods, timing.settlement_periods, width)
    service, hotkey = rig.service(), rig.miners[0].hotkey_ss58
    leaves: dict[int, LedgerLeaf] = {}
    for offset in range(max(revenue) + 4 * timing.buyback_interval_periods):
        if revenue.get(offset):
            leaves[rig.next_period] = rig.leaf(offset + 1, 0, revenue[offset])
        closed = await rig.close([leaves[rig.next_period]] if rig.next_period in leaves else [])
        await service.plan(closed)
        await service.step()
    events = {(e.block, e.extrinsic_index): BuybackRow(e.block, e.extrinsic_index, e.kind, e.signer_coldkey, e.hotkey,
                                                       e.amount_rao) for e in await rig.burns()}
    listings = [(row["run_last_period"] + 1, BuybackRef(
        block=row["block"], extrinsic_index=row["extrinsic_index"], hotkey=row["hotkey"], amount_rao=row["amount_rao"],
        first_period=row["first_period"], last_period=row["run_last_period"]))
        for row in await rig.rows() if row["status"] == "done"]
    paid = Fraction(0)
    for last in range(min(leaves) + delay, max(leaves) + delay + width):
        first_card, last_card = last - width + 1 - delay, last - delay
        burns = card_burns([ref for listed, ref in listings if listed <= last], events, first_period=first_card,
                           last_period=last_card, span=span, known_from=FIRST, tao_usd=PRICE,
                           revenue=lambda key, p: leaves[p].amount_uusd if p in leaves and key == hotkey else 0)
        card = [PeriodLedger(p, PeriodVerdict.GOOD, (leaves[p],) if p in leaves else ())
                for p in range(first_card, last_card + 1)]
        usage = compute_usage(periods=[], card_periods=card, devices={HEX: UsageDevice(1, hotkey, "pixel-8a")}, dw={},
                              burns=[], card_burns=burns, debts_uusd={}, economics=rig.settings.economics,
                              dev_network=False, emission_rao=10**18, tao_usd_uusd=PRICE, gateway_fraud=False)
        paid += usage.alloc_rao.get(1, Fraction(0)) * PRICE / RAO_PER_TAO / width
    return paid / (Fraction(19, 25) * sum(revenue.values()))


@pytest.mark.parametrize("offset", [0, 6, 12, 18, 23])
async def test_a_one_off_rental_is_paid_in_full_wherever_it_falls_in_a_run(tmp_path: Path, offset: int) -> None:
    """ECO2-3: a $30 rental used to be paid 8 %, 33 %, 58 %, 83 % or 100 % by its place in the 24-period buyback run,
    because windows that held it before its burn got nothing. Card usage now counts card_usage_delay periods behind
    the window, so every window that pays it sees the burn covering it."""
    async with _rig(tmp_path, PROD_RUNS) as prod:
        assert await _pay_fraction(prod, {offset: 30_000_000}) == 1


async def test_steady_card_revenue_is_paid_in_full(tmp_path: Path) -> None:
    async with _rig(tmp_path, PROD_RUNS) as prod:
        assert await _pay_fraction(prod, {p: 1_800_000 for p in range(24 * 4)}) == 1


async def test_a_small_miner_is_paid_most_of_its_revenue(tmp_path: Path) -> None:
    """ECO2-3: $0.30 of card rentals a day is β x revenue below the chain's minimum burn, so it is carried to the next
    run and burned at the minimum before it would leave the card window (lead decision N.5): a day's revenue is paid
    in full when its run burns it, the revenue carried a run only in the windows after that burn (77 % in all for
    rentals 10 periods into the run). It was paid 22 % when the burns of every run were matched to whatever the
    window held."""
    async with _rig(tmp_path, PROD_RUNS) as prod:
        frac = await _pay_fraction(prod, {24 * d + 10: 300_000 for d in range(8)})
    assert Fraction(3, 4) < frac < 1
