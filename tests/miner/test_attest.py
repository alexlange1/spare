"""Attestation periods: bundles that validators accept and the sd1 device-set commitment on the chain."""

from __future__ import annotations

from pathlib import Path

from spare.attestation.bundle import verify_bundle
from spare.attestation.status import StatusList
from spare.chain.fake import FakeChain
from spare.crypto.merkle import sorted_ascii_root
from spare.miner.attest import Attestor
from spare.miner.fleet import Fleet
from spare.miner.store import MinerStore
from spare.protocol.attest import AttestationBundle, parse_device_set_payload
from spare.protocol.hub import BundlePush

from .helpers import (
    HOST_INFO,
    MINER,
    MINER2,
    FakeGateway,
    FlakyPhone,
    anchor_block,
    make_host,
    sim_phones,
    sim_verifier,
)

Net = tuple[FakeChain, int]
APB = 20


async def verify_all(chain: FakeChain, bundles: list[AttestationBundle], fleet: Fleet) -> None:
    config = await sim_verifier(chain, apb=APB)
    status = StatusList.disabled_list()
    for bundle in bundles:
        phone = fleet.by_pub(bundle.device_pub)
        assert phone is not None
        anchor = await anchor_block(chain, bundle.anchor_block)
        verdict = verify_bundle(bundle, config=config, anchor=anchor, current_attest_period=bundle.attest_period,
                                status_list=status, announced_spec=phone.spec)
        assert verdict.ok, (verdict.reasons, [v.detail for v in verdict.violations])
        assert verdict.device_id is not None and "sim_root" in verdict.flags
        assert bundle.anchor_block == bundle.attest_period * APB


async def test_host_bundles_verify_and_device_set_is_committed(tmp_path: Path, net: Net,
                                                               gateway: FakeGateway) -> None:
    chain, netuid = net
    host = make_host(tmp_path / "miner", chain, netuid, gateway.url, sim_phones(tmp_path / "phones", 2))
    await host.start()
    try:
        first = await chain.current_block() // APB
        await host.attestor.wait_period(first, 20)
        bundles = host.attestor.bundles()
        assert len(bundles) == 2 and {b.attest_period for b in bundles} == {first}
        await verify_all(chain, bundles, host.fleet)

        commit = await chain.get_commitment(netuid, MINER.hotkey_ss58)
        assert commit is not None
        parsed = parse_device_set_payload(commit.data)
        assert parsed is not None
        period, count, root = parsed
        pubs = [b.device_pub for b in bundles]
        assert (period, count, root) == (first, 2, sorted_ascii_root(pubs))

        # the next period brings fresh bundles and a new commitment, pushed to the gateway too
        await host.attestor.wait_period(first + 1, 20)
        nxt = host.attestor.bundles()
        assert {b.attest_period for b in nxt} == {first + 1}
        assert {b.anchor_block_hash for b in nxt} == {await chain.block_hash((first + 1) * APB)}
        await verify_all(chain, nxt, host.fleet)
        history = await chain.commitment_history(netuid, MINER.hotkey_ss58, 0, await chain.current_block())
        periods = [parse_device_set_payload(c.data)[0] for c in history]  # type: ignore[index]
        assert periods.count(first) == 1 and first + 1 in periods
        await gateway.wait_for(BundlePush, lambda m: m.bundle.attest_period == first + 1, count=2)
    finally:
        await host.stop()


async def test_one_commit_per_period_across_restarts(tmp_path: Path, net: Net) -> None:
    chain, netuid = net
    phones = sim_phones(None, 1)
    fleet = Fleet(phones, miner_hotkey=MINER.hotkey_ss58, host=HOST_INFO)
    await fleet.start()
    published: list[AttestationBundle] = []

    async def publish(bundle: AttestationBundle) -> None:
        published.append(bundle)

    async with MinerStore(tmp_path / "s.sqlite3") as store:
        period = await chain.current_block() // APB
        for _ in range(2):  # a restarted attestor finds the commit in its store
            attestor = Attestor(chain, fleet, store, signer=MINER, netuid=netuid, attest_period_blocks=APB,
                                publish=publish)
            built = await attestor.run_period(period)
            assert len(built) == 1
        history = await chain.commitment_history(netuid, MINER.hotkey_ss58, 0, await chain.current_block())
        assert len(history) == 1
        assert await store.commit_for(period) is not None
    assert len(published) == 2
    await fleet.close()


async def test_late_phone_is_attested_in_the_running_period(tmp_path: Path, net: Net) -> None:
    chain, netuid = net
    good, late = sim_phones(None, 2)
    flaky = FlakyPhone(late, down=True)
    fleet = Fleet([good, flaky], miner_hotkey=MINER.hotkey_ss58, host=HOST_INFO)
    await fleet.start()
    published: list[AttestationBundle] = []

    async def publish(bundle: AttestationBundle) -> None:
        published.append(bundle)

    async with MinerStore(tmp_path / "s.sqlite3") as store:
        attestor = Attestor(chain, fleet, store, signer=MINER, netuid=netuid, attest_period_blocks=APB,
                            publish=publish)
        period = await chain.current_block() // APB
        assert len(await attestor.run_period(period)) == 1
        flaky.down = False
        await fleet.check_all()  # enrolls the phone -> ENROLLED -> attested on the spot
        for _ in range(200):
            if len(attestor.bundles()) == 2:
                break
            await chain.wait_for_block(await chain.current_block() + 1, 5)
        assert len(attestor.bundles()) == 2
        await verify_all(chain, attestor.bundles(), fleet)
        await attestor._tasks.cancel_all()
    await fleet.close()


async def test_unregistered_miner_commit_is_rejected(tmp_path: Path, net: Net) -> None:
    chain, netuid = net
    phones = sim_phones(None, 1)
    fleet = Fleet(phones, miner_hotkey=MINER2.hotkey_ss58, host=HOST_INFO)
    await fleet.start()

    async def publish(bundle: AttestationBundle) -> None:
        return None

    async with MinerStore(tmp_path / "s.sqlite3") as store:
        attestor = Attestor(chain, fleet, store, signer=MINER2, netuid=netuid, attest_period_blocks=APB,
                            publish=publish)
        period = await chain.current_block() // APB
        assert len(await attestor.run_period(period)) == 1
        assert await store.commit_for(period) is None
        assert await chain.get_commitment(netuid, MINER2.hotkey_ss58) is None
    await fleet.close()


async def test_no_phones_no_commit(tmp_path: Path, net: Net) -> None:
    chain, netuid = net
    fleet = Fleet([], miner_hotkey=MINER.hotkey_ss58, host=HOST_INFO)

    async def publish(bundle: AttestationBundle) -> None:
        raise AssertionError("nothing to publish")

    async with MinerStore(tmp_path / "s.sqlite3") as store:
        attestor = Attestor(chain, fleet, store, signer=MINER, netuid=netuid, attest_period_blocks=APB,
                            publish=publish)
        assert await attestor.run_period(await chain.current_block() // APB) == []
    assert await chain.get_commitment(netuid, MINER.hotkey_ss58) is None
