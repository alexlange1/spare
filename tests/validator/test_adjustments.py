"""Refunds checked against the card leases they correct (lead decision H.1): a gateway cannot grief a miner with
invented adjustment leaves, and every ignored one is counted by reason in the status document."""

from __future__ import annotations

import asyncio

import httpx

from spare.config import SimPhoneSpec
from spare.ledger.leaves import build_adjustment_leaf
from spare.protocol.common import new_lease_id
from spare.protocol.ledger import LedgerLeaf, Rail, card_usage_delay
from spare.validator.adjustments import IgnoredAdjustment, adjustment_row, card_floor, check_adjustments, lease_row
from spare.validator.runner import Round
from spare.validator.service import ValidatorService
from spare.validator.store import CardAdjustmentRow
from tests.scoring.builders import adjustment_leaf, lease_id, lease_leaf

from .helpers import Miner, World, announcement, device_pub_of, make_bundle

Why = IgnoredAdjustment


def _refund(n: int, *, seq: int, period: int, ref: int, amount: int, uid: int = 1, pub: int = 1) -> CardAdjustmentRow:
    return adjustment_row(adjustment_leaf(n, period=period, uid=uid, pub=pub, amount=amount).model_copy(
        update={"adj_seq": seq, "ref_period": ref}))


def test_an_adjustment_counts_only_against_its_own_card_lease() -> None:
    lease = lease_row(lease_leaf(1, period=5, uid=1, pub=1, amount=1_000))
    leases = {lease.lease_id: lease}
    honest = _refund(1, seq=1, period=6, ref=5, amount=-400)
    scored = [
        honest,
        _refund(2, seq=1, period=6, ref=5, amount=-50),  # no such lease
        _refund(1, seq=3, period=6, ref=4, amount=-50),  # the lease is not in that period
        _refund(1, seq=4, period=6, ref=5, amount=-50, uid=2),  # another miner's hotkey
        _refund(1, seq=5, period=6, ref=5, amount=-50, pub=2),  # another phone
        _refund(9, seq=1, period=6, ref=2, amount=-70),  # a lease older than this validator checks: published
    ]
    assert check_adjustments(scored, leases, [], floor=3) == {
        (lease_id(2), 1): Why.NO_LEASE, (lease_id(1), 3): Why.NO_LEASE,
        (lease_id(1), 4): Why.LEASE_MISMATCH, (lease_id(1), 5): Why.LEASE_MISMATCH}


def test_the_refunds_of_a_lease_never_exceed_its_amount() -> None:
    lease = lease_row(lease_leaf(1, period=5, uid=1, pub=1, amount=1_000))
    earlier = _refund(1, seq=1, period=6, ref=5, amount=-700)  # indexed before
    scored = [_refund(1, seq=2, period=8, ref=5, amount=-200), _refund(1, seq=3, period=9, ref=5, amount=-200)]
    ignored = check_adjustments(scored, {lease.lease_id: lease}, [earlier], floor=0)
    assert ignored == {(lease.lease_id, 3): Why.EXCEEDS_LEASE}  # 700 + 200 fit, the next 200 does not
    repeat = [*scored[:1], scored[0]]  # the same row seen twice (also in the index) takes from the lease once
    assert check_adjustments(repeat, {lease.lease_id: lease}, [earlier, scored[0]], floor=0) == {}
    mismatched = _refund(1, seq=1, period=6, ref=5, amount=-700, uid=2)  # not this lease's refund
    assert check_adjustments(scored, {lease.lease_id: lease}, [mismatched], floor=0) == {}


def test_the_card_index_horizon_is_180_days() -> None:
    assert card_floor(10_000, 3_600_000) == 10_000 - 180 * 24
    assert card_floor(10_000, 7_000_000) == 10_000 - 2_222  # rounded up: never a period too few


async def _card_lease(world: World, service: ValidatorService, miner: Miner) -> LedgerLeaf:
    """A verified phone of ``miner`` rented and released on the card rail: its lease leaf (its period still open)."""
    phone = miner.phones[0]
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    await service.bundles.submit(await make_bundle(world, miner, phone, period), await announcement(miner, phone),
                                 "probe")
    await service.bundles.verify_pending()
    world.gateway.lease_rail = Rail.CARD
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=world.gateway.app),
                                 base_url="http://gateway.test") as client:
        headers = {"Authorization": f"Bearer {(await client.post('/v1/accounts')).json()['api_key']}"}
        lease = (await client.post("/v1/leases", headers=headers, json={
            "device_pub": await device_pub_of(miner, phone), "max_minutes": 1})).json()
        await asyncio.sleep(1.2)
        closed = (await client.delete(f"/v1/leases/{lease['lease_id']}", headers=headers)).json()
    return LedgerLeaf.model_validate(closed["leaf"])


async def _score_after(world: World, service: ValidatorService, period: int) -> Round:
    """Close, commit and settle ``period``, then run one validator round whose card periods (the window shifted back by
    card_usage_delay) hold it: its refunds are then in the debt lookback."""
    timing = world.settings.timing
    delay = card_usage_delay(timing.buyback_interval_periods, timing.settlement_periods)
    while (period + delay + 1 + timing.settlement_periods) * world.period_ms > world.clock():
        await world.advance(1)
    await world.advance(1)
    await service.watcher.scan_to_head()
    await service.ledger.check_once()
    current = await service.runner.score_round()
    assert current is not None and current.window.card_first_period <= period <= current.window.card_last_period
    return current


async def test_invented_refunds_are_left_out_and_counted(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=41)])
    stranger = await world.add_miner(2, [])
    original = await _card_lease(world, service, miner)
    later = original.period + 1
    honest = build_adjustment_leaf(original, period=later, adj_seq=1, amount_uusd=-10)
    world.gateway.extra_leaves[later] = [
        honest,
        build_adjustment_leaf(original, period=later, adj_seq=2, amount_uusd=-original.amount_uusd),  # too much
        honest.model_copy(update={"adj_seq": 3, "miner_hotkey": stranger.hotkey}),  # charged to another miner
        honest.model_copy(update={"lease_id": new_lease_id()}),  # a lease that never was
    ]
    current = await _score_after(world, service, later)
    assert current.window.card_first_period <= original.period
    assert current.ignored_adjustments == {"exceeds_lease": 1, "lease_mismatch": 1, "no_lease": 1}
    assert [(r.lease_id, r.adj_seq, r.amount_uusd) for r in current.inputs.refunds] == [(original.lease_id, 1, -10)]
    assert (await service.runner.status()).ignored_adjustments == current.ignored_adjustments


async def test_an_unpaid_charge_taken_back_in_its_lease_s_own_period_counts(world: World,
                                                                            service: ValidatorService) -> None:
    """G.3 x H.1: when a card lease of a disputed account ends, the gateway takes its unpaid charge back as an
    adjustment in the lease leaf's own period (ref_period == period, adj_seq 1, spare.gateway.refunds
    .take_back_unpaid). Validators count it like any other refund of that lease."""
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=41)])
    original = await _card_lease(world, service, miner)
    assert original.amount_uusd > 0
    clawback = build_adjustment_leaf(original, period=original.period, adj_seq=1, amount_uusd=-original.amount_uusd)
    world.gateway.extra_leaves[original.period] = [clawback]
    current = await _score_after(world, service, original.period)
    assert current.ignored_adjustments == {}
    leases = [leaf for p in current.inputs.card_periods for leaf in p.leaves if leaf.lease_id == original.lease_id]
    assert sorted(leases, key=lambda leaf: leaf.adj_seq) == [original, clawback]
    assert [(r.lease_id, r.adj_seq, r.amount_uusd) for r in current.inputs.refunds] == [
        (original.lease_id, 1, -original.amount_uusd)]
