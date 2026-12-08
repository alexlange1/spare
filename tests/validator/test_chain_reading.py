"""Chain reading: buyback events, device-set commitments, emission integration and the scan cursor."""

from __future__ import annotations

import asyncio

import httpx

from spare.chain.keys import dev_bundle
from spare.config import SimPhoneSpec
from spare.protocol.common import ZERO_HASH
from spare.protocol.ledger import PeriodHeader, Rail
from spare.scoring import ScoringInputs
from spare.validator.chainwatch import emission_stride
from spare.validator.devicesets import device_runs
from spare.validator.runner import GammaCheck, check_gamma_claims, device_records, realized_emission_rao
from spare.validator.service import ValidatorService
from spare.validator.store import SnapshotRow

from .helpers import MOCK, TAO, TAO_USD_UUSD, World, announcement, device_pub_of, make_bundle


async def test_card_burns_count_per_miner_and_only_from_the_buyback_coldkey(world: World,
                                                                            service: ValidatorService) -> None:
    chain, netuid = world.chain, world.netuid
    stranger = dev_bundle("//Spare/Stranger/Cold", "//Spare/Stranger", MOCK)
    renter = dev_bundle("//Spare/Renter/Cold", "//Spare/Renter", MOCK)
    miner = await world.add_miner(1, [])
    for key in (stranger, renter):
        await chain.fund(key.coldkey_ss58, 100 * TAO)
    for hotkey, rao in ((miner.hotkey, 2 * TAO), (world.owner.hotkey_ss58, TAO), (miner.hotkey, TAO)):
        assert (await chain.stake_burn(netuid, rao, world.buyback, hotkey_ss58=hotkey)).success
    assert (await chain.stake_burn(netuid, 5 * TAO, stranger, hotkey_ss58=miner.hotkey)).success
    await chain.sudo_set(netuid, "gamma_enabled", True)
    assert (await chain.mint_gamma(netuid, renter, 3 * TAO)).success
    await world.advance(12)
    await service.watcher.scan_to_head()
    events = await service.store.buybacks(0, 10**9)
    assert sorted((e.kind, e.amount_rao) for e in events) == [
        ("gamma_mint", 3 * TAO), ("stake_burn", TAO), ("stake_burn", TAO), ("stake_burn", 2 * TAO),
        ("stake_burn", 5 * TAO)]
    await service.ledger.check_once()
    window = await service.runner.window()
    assert window is not None
    inputs, counted, _batches, _ignored = await service.runner.build_inputs(window)
    assert sorted((b.rail, b.miner_hotkey, b.rao, b.uusd) for b in inputs.burns) == sorted([
        (Rail.CARD, miner.hotkey, 3 * TAO, 3 * TAO_USD_UUSD),
        (Rail.CARD, world.owner.hotkey_ss58, TAO, TAO_USD_UUSD)])  # no gamma revenue, so no gamma burn
    assert counted == 4 * TAO
    assert inputs.tao_usd_uusd == TAO_USD_UUSD and inputs.miner_emission_rao > 0
    # a full rescan from block 0 adds nothing
    await service.store.set_chain_cursor(0)
    await service.watcher.scan_to_head()
    assert len(await service.store.buybacks(0, 10**9)) == 5


async def _gamma_round(world: World, service: ValidatorService, *, spent_units: int) -> tuple[ScoringInputs, int]:
    """A renter minted and spent gamma at the service hotkey long before the window; one gamma lease ends inside it.
    Returns the window's inputs and the lease's amount."""
    chain, netuid = world.chain, world.netuid
    renter = dev_bundle("//Spare/Renter/Cold", "//Spare/Renter", MOCK)
    await chain.fund(renter.coldkey_ss58, 100 * TAO)
    await chain.sudo_set(netuid, "gamma_enabled", True)
    assert (await chain.set_service(netuid, "https://gateway.spare.test/services", world.owner)).success
    assert (await chain.mint_gamma(netuid, renter, TAO)).success
    assert (await chain.spend_gamma(netuid, world.owner.hotkey_ss58, renter.hotkey_ss58, spent_units)).success
    await world.advance(16)  # the mint and the spend are long before the scoring window
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=1)])
    world.gateway.lease_rail = Rail.GAMMA
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=world.gateway.app),
                                 base_url="http://gateway.test") as client:
        headers = {"Authorization": f"Bearer {(await client.post('/v1/accounts')).json()['api_key']}"}
        lease = (await client.post("/v1/leases", headers=headers, json={
            "device_pub": await device_pub_of(miner, miner.phones[0]), "max_minutes": 1})).json()
        await asyncio.sleep(1.2)
        leaf = (await client.delete(f"/v1/leases/{lease['lease_id']}", headers=headers)).json()["leaf"]
    assert leaf["rail"] == "gamma" and leaf["amount_uusd"] > 0
    await world.advance(8)
    await service.watcher.scan_to_head()
    await service.ledger.check_once()
    window = await service.runner.window()
    assert window is not None and window.first_period <= leaf["period"] <= window.last_period
    mints = [e for e in await service.store.buybacks(window.start_block, window.end_block) if e.kind == "gamma_mint"]
    assert mints == []  # no gamma was minted in the window
    inputs, _counted, _batches, _ignored = await service.runner.build_inputs(window)
    return inputs, leaf["amount_uusd"]


async def test_gamma_spent_before_the_window_still_backs_its_revenue(world: World, service: ValidatorService) -> None:
    world.gateway.gamma_spent_cum_uusd = 2_000_000
    inputs, amount = await _gamma_round(world, service, spent_units=2_000_000_000)
    assert [(b.rail, b.uusd) for b in inputs.burns if b.rail is Rail.GAMMA] == [(Rail.GAMMA, amount)]  # β = 1: s = 1
    assert not inputs.gateway_fraud


async def test_gamma_claims_beyond_the_chain_are_fraud(world: World, service: ValidatorService) -> None:
    world.gateway.gamma_spent_cum_uusd = 3_000_000  # the chain shows only $2 spent at the service
    inputs, _amount = await _gamma_round(world, service, spent_units=2_000_000_000)
    assert inputs.gateway_fraud and not [b for b in inputs.burns if b.rail is Rail.GAMMA]


def _header(period: int, *, gamma: int, cum: int, spent: int, first: bool = False) -> PeriodHeader:
    return PeriodHeader(netuid=2, period=period, period_ms=1000, start_ms=period * 1000, end_ms=period * 1000 + 1000,
                        leaf_count=0, root=ZERO_HASH, prev=ZERO_HASH if first else "ab" * 32,
                        revenue_uusd={"gamma": gamma} if gamma else {}, up_ms=0, available_root=ZERO_HASH,
                        available_count=0, gamma_spent_cum_uusd=spent, gamma_revenue_cum_uusd=cum,
                        gateway_key="5DPkoCC9u8i6NpPzNqUzCsUMoiYt64fRuqGeaEkHKfr16SqA")


def test_gamma_claims_must_chain_and_stay_below_the_spend() -> None:
    honest = [_header(9, gamma=0, cum=40, spent=100), _header(10, gamma=30, cum=70, spent=100),
              _header(11, gamma=0, cum=70, spent=120)]
    assert check_gamma_claims(honest, 150) == GammaCheck((), True)
    assert check_gamma_claims([None, _header(10, gamma=30, cum=30, spent=30, first=True)], None).problems == ()
    reset = [honest[0], _header(10, gamma=30, cum=30, spent=100), honest[2]]
    assert len(check_gamma_claims(reset, 150).problems) == 2  # both links of the reset period break
    assert check_gamma_claims([_header(10, gamma=30, cum=0, spent=30, first=True)], 30).problems
    assert check_gamma_claims([*honest[:2], _header(11, gamma=0, cum=70, spent=60)], 150).problems  # revenue > spend
    assert check_gamma_claims(honest, 119).problems  # the chain shows less spent than the header claims
    gap = check_gamma_claims([honest[0], None, honest[2]], 150)
    assert gap == GammaCheck((), False)
    assert check_gamma_claims([None, *honest[1:]], 150).complete is False  # the period before the window is missing


async def test_device_set_commitments_resolve_and_build_runs(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=1), SimPhoneSpec(index=1, seed=2)])
    pubs = []
    period = await world.current_attest_period()
    for p in (period, period + 1):
        await world.enter_attest_period(p)
        pubs = []
        for phone in miner.phones:
            bundle = await make_bundle(world, miner, phone, p)
            await service.bundles.submit(bundle, await announcement(miner, phone), "probe")
            pubs.append(bundle.device_pub)
        await world.commit_device_set(miner, p, pubs)
    await world.commit_device_set(miner, period, pubs[:1])  # written outside its period: ignored
    await world.chain.mine(3)
    await service.bundles.verify_pending()
    await service.watcher.scan_to_head()
    rows = await service.store.device_set_commitments()
    assert len(rows) == 3
    commits = await service.devicesets.commits()
    assert sorted(c.attest_period for c in commits) == [period, period + 1]
    assert all(c.device_pubs == frozenset(pubs) for c in commits)
    metagraph = await world.chain.metagraph(world.netuid)
    records = device_records(await service.store.verdicts(), metagraph, period + 1)
    runs = device_runs(records, commits, period + 1)
    assert {run.length for run in runs.values()} == {2}


async def test_unreproducible_root_stays_unresolved(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=3)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    bundle = await make_bundle(world, miner, miner.phones[0], period)
    await service.bundles.submit(bundle, await announcement(miner, miner.phones[0]), "probe")
    await world.commit_device_set(miner, period, [bundle.device_pub, "ab" * 32])
    await world.chain.mine(3)
    await service.watcher.scan_to_head()
    assert await service.devicesets.commits() == ()
    (row,) = await service.store.device_set_commitments()
    assert row.device_pubs is None and row.count == 2


async def test_emission_reads_only_fixed_blocks(world: World, service: ValidatorService) -> None:
    """ECO-11: E integrates the snapshots at the window's start and end and the stride blocks between them, so a
    window-boundary snapshot an earlier round stored inside this window changes nothing."""
    await world.advance(16)
    await service.watcher.scan_to_head()
    window = await service.runner.window()
    assert window is not None
    before = realized_emission_rao(await service.runner._snapshots(window), window.start_block,  # noqa: SLF001
                                   window.end_block)
    stride = emission_stride(world.apb)
    inside = next(b for b in range(window.start_block + 1, window.end_block) if b % stride)
    await service.store.put_snapshot(SnapshotRow(inside, 10, 10**12, 10**15, TAO_USD_UUSD))  # an old round's end
    after = realized_emission_rao(await service.runner._snapshots(window), window.start_block,  # noqa: SLF001
                                  window.end_block)
    assert before > 0 and after == before


def test_emission_is_integrated_piecewise() -> None:
    price = TAO  # 1 TAO per alpha
    snaps = [SnapshotRow(0, 10, 1_000, price, None), SnapshotRow(100, 10, 2_000, price, None),
             SnapshotRow(150, 10, 2_000, 2 * price, None)]
    # blocks 50..100 at 100/block, 100..150 at 200/block, 150..200 at 400/block
    assert realized_emission_rao(snaps, 50, 200) == 50 * 100 + 50 * 200 + 50 * 400
    assert realized_emission_rao(snaps, 120, 120) == 0
    assert realized_emission_rao([SnapshotRow(0, 0, 5, price, None)], 0, 10) == 0
    # no snapshot at the start: the earliest one holds from the start
    assert realized_emission_rao(snaps[1:], 50, 150) == 100 * 200
