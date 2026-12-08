"""Chain reading: buyback events, device-set commitments, emission integration and the scan cursor."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest

from spare.chain.adapter import TxResult
from spare.chain.keys import dev_bundle, keypair_from_dev_uri
from spare.config import SimPhoneSpec
from spare.crypto.canonical import hash_canonical
from spare.crypto.merkle import sorted_ascii_root
from spare.ledger.period import PeriodBuilder
from spare.protocol.common import ZERO_HASH
from spare.protocol.ledger import (
    AllocMode,
    BuybackRef,
    LeafKind,
    LedgerLeaf,
    PeriodFile,
    PeriodHeader,
    Rail,
    card_usage_delay,
)
from spare.protocol.status import PeriodVerdict
from spare.scoring import CardBurn, PeriodLedger, RailBurn, ScoringInputs
from spare.validator import bundles
from spare.validator.chainwatch import emission_stride
from spare.validator.devicesets import DeviceSetResolver, device_runs
from spare.validator.runner import (
    GammaCheck,
    ScoringWindow,
    WeightRunner,
    check_gamma_claims,
    device_records,
    realized_emission_rao,
)
from spare.validator.service import ValidatorService
from spare.validator.store import META_FIRST_LEDGER_PERIOD, DeviceSetRow, SnapshotRow, ValidatorStore, VerdictRow

from .helpers import MOCK, TAO, TAO_USD_UUSD, Miner, World, announcement, device_pub_of, make_bundle


async def _card_lease(world: World, miner: Miner) -> LedgerLeaf:
    """One card lease of ``miner``'s first phone, rented and released: its leaf."""
    world.gateway.lease_rail = Rail.CARD
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=world.gateway.app),
                                 base_url="http://gateway.test") as client:
        headers = {"Authorization": f"Bearer {(await client.post('/v1/accounts')).json()['api_key']}"}
        lease = (await client.post("/v1/leases", headers=headers, json={
            "device_pub": await device_pub_of(miner, miner.phones[0]), "max_minutes": 1})).json()
        await asyncio.sleep(1.2)
        leaf = (await client.delete(f"/v1/leases/{lease['lease_id']}", headers=headers)).json()["leaf"]
    return LedgerLeaf.model_validate(leaf)


async def test_card_burns_count_for_the_periods_their_listing_names(world: World, service: ValidatorService) -> None:
    """ECO2-3 (lead decision N.5): a card burn counts for the card leaves of the periods its header listing names, and
    only if the chain shows it at that place, by the buyback coldkey, naming that miner, for that amount. Card usage
    counts in the window shifted back by card_usage_delay, so the burn of a leaf's run is listed before the leaf is
    first scored."""
    chain, netuid = world.chain, world.netuid
    stranger = dev_bundle("//Spare/Stranger/Cold", "//Spare/Stranger", MOCK)
    renter = dev_bundle("//Spare/Renter/Cold", "//Spare/Renter", MOCK)
    for key in (stranger, renter):
        await chain.fund(key.coldkey_ss58, 100 * TAO)
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=1)])
    leaf = await _card_lease(world, miner)
    burn = await chain.stake_burn(netuid, 2 * TAO, world.buyback, hotkey_ss58=miner.hotkey)
    foreign = await chain.stake_burn(netuid, 5 * TAO, stranger, hotkey_ss58=miner.hotkey)
    other = await chain.stake_burn(netuid, TAO, world.buyback, hotkey_ss58=world.owner.hotkey_ss58)
    unlisted = await chain.stake_burn(netuid, TAO, world.buyback, hotkey_ss58=miner.hotkey)
    await chain.sudo_set(netuid, "gamma_enabled", True)
    assert (await chain.mint_gamma(netuid, renter, 3 * TAO)).success

    def ref(tx: TxResult, hotkey: str, rao: int) -> BuybackRef:
        assert tx.success and tx.block is not None and tx.extrinsic_index is not None
        return BuybackRef(block=tx.block, extrinsic_index=tx.extrinsic_index, hotkey=hotkey, amount_rao=rao,
                          first_period=leaf.period, last_period=leaf.period)

    world.gateway.buyback_refs[world.gateway.next_period] = [
        ref(burn, miner.hotkey, 2 * TAO), ref(foreign, miner.hotkey, 5 * TAO),  # not the buyback coldkey's
        ref(other, world.owner.hotkey_ss58, TAO), ref(unlisted, miner.hotkey, 7 * TAO)]  # not what the chain shows
    timing = world.settings.timing
    delay = card_usage_delay(timing.buyback_interval_periods, timing.settlement_periods)
    while (leaf.period + delay + 1 + timing.settlement_periods) * world.period_ms > world.clock():
        await world.advance(1)
    await world.advance(1)
    await service.watcher.scan_to_head()
    events = await service.store.buybacks(0, 10**9)
    assert sorted((e.kind, e.amount_rao) for e in events) == [
        ("gamma_mint", 3 * TAO), ("stake_burn", TAO), ("stake_burn", TAO), ("stake_burn", 2 * TAO),
        ("stake_burn", 5 * TAO)]
    await service.ledger.check_once()
    window = await service.runner.window()
    assert window is not None and window.card_first_period <= leaf.period <= window.card_last_period
    assert not window.first_period <= leaf.period <= window.last_period, "not yet scored in the window itself"
    inputs, counted, _batches, _ignored = await service.runner.build_inputs(window)
    assert inputs.card_burns == (CardBurn(miner.hotkey, 2 * TAO, 2 * TAO_USD_UUSD, leaf.period, leaf.period,
                                          leaf.amount_uusd),
                                 CardBurn(world.owner.hotkey_ss58, TAO, TAO_USD_UUSD, leaf.period, leaf.period, 0))
    assert counted == 3 * TAO and inputs.burns == ()  # no gamma revenue, so no gamma burn
    assert inputs.tao_usd_uusd == TAO_USD_UUSD and inputs.miner_emission_rao > 0
    # a full rescan from block 0 adds nothing
    await service.store.set_chain_cursor(0)
    await service.watcher.scan_to_head()
    assert len(await service.store.buybacks(0, 10**9)) == 5


async def _gamma_round(world: World, service: ValidatorService, *, spent_units: int
                       ) -> tuple[ScoringInputs, int, ScoringWindow]:
    """A renter minted and spent gamma at the service hotkey long before the window; one gamma lease ends inside it.
    Returns the window's inputs, the lease's amount and the window."""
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
    return inputs, leaf["amount_uusd"], window


async def test_gamma_spent_before_the_window_still_backs_its_revenue(world: World, service: ValidatorService) -> None:
    world.gateway.gamma_spent_cum_uusd = 2_000_000
    inputs, amount, _window = await _gamma_round(world, service, spent_units=2_000_000_000)
    assert [(b.rail, b.uusd) for b in inputs.burns if b.rail is Rail.GAMMA] == [(Rail.GAMMA, amount)]  # β = 1: s = 1
    assert not inputs.gateway_fraud


async def test_gamma_claims_beyond_the_chain_are_fraud(world: World, service: ValidatorService) -> None:
    world.gateway.gamma_spent_cum_uusd = 3_000_000  # the chain shows only $2 spent at the service
    inputs, _amount, _window = await _gamma_round(world, service, spent_units=2_000_000_000)
    assert inputs.gateway_fraud and not [b for b in inputs.burns if b.rail is Rail.GAMMA]


async def test_a_ledger_restarted_in_the_window_is_gamma_fraud(world: World, service: ValidatorService) -> None:
    """ECO2-1 variant B: a header with prev = zeros after the gateway's first period restarts the cumulative gamma
    count, so the spend counted before it could be claimed again. It is never taken for the ledger's first period, and
    the gamma check treats it as fraud for every window that holds it."""
    world.gateway.gamma_spent_cum_uusd = 2_000_000
    restart = world.gateway.first_period + 9
    world.gateway.restart_at.add(restart)
    inputs, _amount, window = await _gamma_round(world, service, spent_units=2_000_000_000)
    assert window.first_period - 1 <= restart <= window.last_period
    assert inputs.gateway_fraud and not [b for b in inputs.burns if b.rail is Rail.GAMMA]
    assert await service.store.meta_int(META_FIRST_LEDGER_PERIOD) != restart


GATEWAY = "5DPkoCC9u8i6NpPzNqUzCsUMoiYt64fRuqGeaEkHKfr16SqA"


def _chain(start: int, *claims: tuple[int, int, int], genesis: int | None = None) -> dict[int, PeriodHeader]:
    """Headers of periods ``start``.. with ``(gamma revenue, cumulative gamma revenue, gamma spent)`` each, every one
    chained by hash to the one before it; ``genesis`` (if given) has prev = zeros, as the gateway's first header."""
    headers: dict[int, PeriodHeader] = {}
    for period, (gamma, cum, spent) in enumerate(claims, start):
        before = headers.get(period - 1)
        prev = ZERO_HASH if period == genesis else hash_canonical(before) if before is not None else "ab" * 32
        headers[period] = PeriodHeader(
            netuid=2, period=period, period_ms=1000, start_ms=period * 1000, end_ms=period * 1000 + 1000,
            leaf_count=0, root=ZERO_HASH, prev=prev, revenue_uusd={"gamma": gamma} if gamma else {}, up_ms=0,
            available_root=ZERO_HASH, available_count=0, gamma_spent_cum_uusd=spent, gamma_revenue_cum_uusd=cum,
            gateway_key=GATEWAY)
    return headers


def _problems(headers: dict[int, PeriodHeader | None], spent: int | None = 150, first: int | None = 0) -> int:
    return len(check_gamma_claims(headers, spent, first_ledger_period=first).problems)


def test_gamma_claims_must_chain_and_stay_below_the_spend() -> None:
    honest = _chain(9, (0, 40, 100), (30, 70, 100), (0, 70, 120))
    assert check_gamma_claims(honest, 150, first_ledger_period=0) == GammaCheck((), True)
    assert _problems({**honest, 10: honest[10].model_copy(update={"gamma_revenue_cum_uusd": 30})}) == 2  # a reset
    assert _problems({**honest, 11: honest[11].model_copy(update={"gamma_spent_cum_uusd": 60})}) == 2  # > spend
    assert _problems(honest, 119) == 1  # the chain shows less spent than the header claims
    gap = check_gamma_claims({**honest, 10: None}, 150, first_ledger_period=0)
    assert gap == GammaCheck((), False)
    assert not check_gamma_claims({**honest, 9: None}, 150, first_ledger_period=0).complete  # the period before


def test_a_gamma_count_starts_only_at_the_gateways_first_period() -> None:
    """The first header (prev = zeros) counts only its own revenue; a later one with prev = zeros restarts the count
    and is fraud (ECO2-1 variant B), also when the validator never saw the real first period."""
    first = _chain(10, (30, 30, 30), (0, 30, 40), genesis=10)
    assert check_gamma_claims({9: None, **first}, None, first_ledger_period=10) == GammaCheck((), True)
    assert _problems({9: None, **first}, None, first=10) == 0
    assert _problems({9: None, **first}, None, first=5) == 1  # the ledger started at 5: this is a restart
    assert _problems({9: None, **first}, None, first=None) == 1
    assert _problems({9: _chain(9, (0, 0, 30))[9], **first}, None, first=10) == 1  # a header before the "first"
    assert _problems({9: None, **_chain(10, (30, 0, 30), (0, 0, 40), genesis=10)}, None, first=10) == 1


def test_gamma_revenue_is_never_negative_and_the_chain_is_checked_by_hash() -> None:
    """ECO2-1 variant A: a gamma 'refund' lowers the count so the next period can claim the same spend again. Gamma
    has no refunds, so negative gamma revenue is fraud, whatever the spend says; so is a link that does not chain by
    hash, a spend that goes down, or any header claiming more than its own spend."""
    lease, refund = 1_800_000, -1_800_000
    alternating = _chain(9, (lease, lease, lease), (refund, 0, lease), (lease, lease, lease), (refund, 0, lease))
    assert _problems(alternating, lease) == 2
    assert _problems(_chain(9, (lease, lease, 0), (refund, 0, 0), (lease, lease, 0), (refund, 0, 0)), None) == 4
    unchained = {**alternating, 10: alternating[10].model_copy(update={"prev": "cd" * 32})}
    assert any("does not chain" in p for p in check_gamma_claims(unchained, lease, first_ledger_period=0).problems)
    assert _problems(_chain(9, (0, 0, 50), (0, 0, 40))) == 1  # the spend went down
    assert _problems(_chain(9, (40, 40, 30), (0, 40, 50))) == 1  # an earlier header claimed more than its spend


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


async def test_a_bundle_pushed_after_the_commitment_never_breaks_it(world: World, service: ValidatorService,
                                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    """VAL3-3: a phone attested later in the period (retried, joined, back) pushes its bundle after the miner's
    commitment landed. The validator then holds more bundles than the commitment names; it used to try only the full
    set, so the commitment never reproduced and the whole host had none for the period."""
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=1), SimPhoneSpec(index=1, seed=2)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    first, late = [await make_bundle(world, miner, phone, period) for phone in miner.phones]
    await service.bundles.submit(first, await announcement(miner, miner.phones[0]), "probe")
    await world.commit_device_set(miner, period, [first.device_pub])
    landed_ms = await world.chain.block_timestamp_ms(await world.chain.current_block())
    monkeypatch.setattr(bundles, "now_ms", lambda: landed_ms + 1)
    await service.bundles.submit(late, await announcement(miner, miner.phones[1]), "probe")
    await world.chain.mine(3)
    assert await service.bundles.verify_pending() == 2
    await service.watcher.scan_to_head()
    (commit,) = await service.devicesets.commits()
    assert commit.device_pubs == {first.device_pub}
    assert await service.store.verified_device_pubs(miner.hotkey, period) == {first.device_pub, late.device_pub}


async def test_device_set_candidates_are_cut_at_the_commitments_block_time(tmp_path: Path) -> None:
    apb, period, hk = 10, 100, "hk"
    a, b, c = "aa" * 32, "bb" * 32, "cc" * 32
    block = period * apb + 5
    store = ValidatorStore(tmp_path / "v.sqlite3")
    await store.open()
    try:
        await store.put_bundle(a, period, hk, "{}", "probe", 1_000)
        await store.put_bundle(b, period, hk, "{}", "probe", 1_500)  # arrived in time, but never verifies
        await store.put_bundle(c, period, hk, "{}", "probe", 3_000)  # pushed after the commitment landed
        for pub in (a, c):
            await store.put_verdict(VerdictRow(pub, period, hk, True, (), (), "id-" + pub[:2], None, "m", "m", "14",
                                               (), False), 3_500)
        assert await store.replace_bundle(b, period, hk, "{1}", "probe", max_attempts=4)  # still arrived at 1 500
        assert await store.pushed_device_pubs(hk, period, until_ms=2_000) == {a, b}
        await store.put_device_set_commitment(DeviceSetRow(hk, block, period, 1, sorted_ascii_root([a]), None))
        resolver = DeviceSetResolver(store, attest_period_blocks=apb)
        assert await resolver.resolve_pending(period) == 0  # without the block's time only the full sets are tried
        await store.put_block_times([(block, 2_000)])
        assert await resolver.resolve_pending(period) == 1  # the verified bundles that had arrived by then
        (commit,) = await resolver.commits()
        assert commit.device_pubs == {a}
        await store.put_device_set_commitment(DeviceSetRow(hk, block + 1, period, 2, sorted_ascii_root([a, b]), None))
        await store.put_block_times([(block + 1, 2_500)])
        assert await resolver.resolve_pending(period) == 1  # every bundle that had arrived by then
        await store.put_device_set_commitment(DeviceSetRow(hk, block + 2, period, 1, sorted_ascii_root([c]), None))
        await store.put_block_times([(block + 2, 2_600)])
        assert await resolver.resolve_pending(period) == 0  # never a set of later bundles only
    finally:
        await store.close()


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


# ---------------------------------------------------------------------------------------------- ECO2-1 variant B


_PERIOD_MS = 3_600_000
_P0 = 500_000  # the gateway's first ledger period
_LEASE_MS = 3_599_999
_SPEND = _LEASE_MS * 30_000 // 60_000  # one hour of gamma, really spent at the service hotkey once


def _gamma_ledger(lease_periods: set[int], restart: int, until: int) -> list[PeriodFile]:
    """Periods ``_P0..until``, each with one hour-long gamma lease in ``lease_periods``; ``restart`` starts the hash
    chain and the gamma count over (prev = zeros). Every header claims the one real spend."""
    builder = PeriodBuilder(netuid=2, period_ms=_PERIOD_MS, signer=keypair_from_dev_uri("//Spare/Gateway", MOCK))
    files: list[PeriodFile] = []
    for period in range(_P0, until + 1):
        start = period * _PERIOD_MS
        leaves = [LedgerLeaf(
            kind=LeafKind.LEASE, lease_id=f"ls_{period:024x}", period=period, miner_hotkey=GATEWAY,
            device_pub="aa" * 32, renter="bb" * 32, rail=Rail.GAMMA, payment_ref="cc" * 32, price_uusd_per_min=30_000,
            billed_ms=_LEASE_MS, amount_uusd=_SPEND, demand_class="pixel-8a", start_ms=start, end_ms=start + _LEASE_MS,
            receipts_root="dd" * 32, receipt_count=3, gateway_nonce="ee" * 32, alloc=AllocMode.DEVICE,
            candidate_count=1, candidates_root="ff" * 32)] if period in lease_periods else []
        before = None if period in (_P0, restart) else files[-1]
        files.append(builder.build(period, leaves, ZERO_HASH if before is None else before.header_hash,
                                   up_ms=_PERIOD_MS, gamma_spent_cum_uusd=_SPEND,
                                   prev_gamma_revenue_cum_uusd=0 if before is None else
                                   before.header.gamma_revenue_cum_uusd))
    return files


async def _gamma_burn_of(store: ValidatorStore, files: list[PeriodFile], first: int, last: int
                         ) -> tuple[RailBurn | None, bool]:
    """The runner's gamma burn for the window ``[first, last]``, all its periods GOOD."""

    class Chain:
        async def gamma_spends(self, netuid: int, service: str, block: int) -> dict[str, int]:
            return {"renter": _SPEND * 1_000}

    by_period = {pf.header.period: pf for pf in files}
    periods = tuple(PeriodLedger(p, PeriodVerdict.GOOD, tuple(by_period[p].leaves), by_period[p].header.revenue_uusd)
                    for p in range(first, last + 1))
    runner = WeightRunner(store, Chain(), None, settings=MOCK, signer=None,  # type: ignore[arg-type]
                          buyback_coldkey=lambda: None)
    window = ScoringWindow(first_period=first, last_period=last, start_block=0, end_block=10**6,
                           start_ms=first * _PERIOD_MS, end_ms=(last + 3) * _PERIOD_MS, current_attest_period=10,
                           card_first_period=first - 27, card_last_period=last - 27, card_start_block=0)
    return await runner._gamma_burn(window, periods, TAO_USD_UUSD, GATEWAY)  # noqa: SLF001


async def test_a_spend_is_never_claimed_twice_after_a_restart(tmp_path: Path) -> None:
    """ECO2-1 variant B, after the restart left the window: the one real spend was claimed at the gateway's first
    period; the gateway starts its count over and, once the restart is out of the window, claims the same spend
    again. Inside the window everything chains, but this validator verified the earlier, higher count: fraud, no
    gamma burn. A window that holds the restart is fraud by the restart itself."""
    restart, reclaim = _P0 + 25, _P0 + 30
    files = _gamma_ledger({_P0, reclaim}, restart, _P0 + 50)
    store = ValidatorStore(tmp_path / "validator.sqlite3")
    await store.open()
    try:
        await store.set_meta(META_FIRST_LEDGER_PERIOD, str(_P0))
        for pf in files:
            await store.put_period_file(pf.header.period, pf.header_hash, pf.model_dump_json(), "good", 0)
            await store.note_gamma_count(pf.header.period, pf.header.gamma_revenue_cum_uusd)
        assert await store.gamma_high_water() == (_P0, _SPEND)
        assert await _gamma_burn_of(store, files, _P0 + 24, _P0 + 47) == (None, True)  # holds the restart
        burn, fraud = await _gamma_burn_of(store, files, _P0 + 27, _P0 + 50)
        assert fraud and burn is None, "the same spend is claimed again"
    finally:
        await store.close()
