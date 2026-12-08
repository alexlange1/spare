"""Chain reading: buyback events, device-set commitments, emission integration and the scan cursor."""

from __future__ import annotations

from spare.chain.keys import dev_bundle
from spare.config import SimPhoneSpec
from spare.protocol.ledger import Rail
from spare.validator.devicesets import device_runs
from spare.validator.runner import device_records, realized_emission_rao
from spare.validator.service import ValidatorService
from spare.validator.store import SnapshotRow

from .helpers import MOCK, TAO, TAO_USD_UUSD, World, announcement, make_bundle


async def test_buybacks_count_only_the_buyback_coldkey_and_gamma(world: World, service: ValidatorService) -> None:
    chain, netuid = world.chain, world.netuid
    stranger = dev_bundle("//Spare/Stranger/Cold", "//Spare/Stranger", MOCK)
    renter = dev_bundle("//Spare/Renter/Cold", "//Spare/Renter", MOCK)
    for key in (stranger, renter):
        await chain.fund(key.coldkey_ss58, 100 * TAO)
    assert (await chain.stake_burn(netuid, 2 * TAO, world.buyback, hotkey_ss58=world.owner.hotkey_ss58)).success
    assert (await chain.stake_burn(netuid, 5 * TAO, stranger, hotkey_ss58=world.owner.hotkey_ss58)).success
    await chain.sudo_set(netuid, "gamma_enabled", True)
    assert (await chain.mint_gamma(netuid, renter, 3 * TAO)).success
    await world.advance(12)
    await service.watcher.scan_to_head()
    events = await service.store.buybacks(0, 10**9)
    assert sorted((e.kind, e.amount_rao) for e in events) == [
        ("gamma_mint", 3 * TAO), ("stake_burn", 2 * TAO), ("stake_burn", 5 * TAO)]
    await service.ledger.check_once()
    window = await service.runner.window()
    assert window is not None
    inputs, counted, _batches = await service.runner.build_inputs(window)
    burns = {b.rail: b for b in inputs.burns}
    assert burns[Rail.CARD].rao == 2 * TAO and burns[Rail.CARD].uusd == 2 * TAO_USD_UUSD
    assert burns[Rail.GAMMA].rao == 3 * TAO
    assert burns[Rail.GAMMA].uusd == 0  # the stub's headers report no gamma spent: nothing verified as burned
    assert counted == 5 * TAO
    assert inputs.tao_usd_uusd == TAO_USD_UUSD and inputs.miner_emission_rao > 0
    # a full rescan from block 0 adds nothing
    await service.store.set_chain_cursor(0)
    await service.watcher.scan_to_head()
    assert len(await service.store.buybacks(0, 10**9)) == 3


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
