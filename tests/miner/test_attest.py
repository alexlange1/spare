"""Attestation periods: bundles that validators accept and the sd1 device-set commitment on the chain."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from spare.attestation.bundle import verify_bundle
from spare.attestation.status import StatusList
from spare.chain.adapter import TxResult
from spare.chain.fake import FakeChain
from spare.config import FINNEY_GENESIS, Network, NetworkMismatch
from spare.crypto.merkle import sorted_ascii_root
from spare.miner.attest import Attestor
from spare.miner.fleet import Fleet
from spare.miner.store import MinerStore
from spare.protocol.attest import AttestationBundle, device_set_payload, parse_device_set_payload
from spare.protocol.attest import anchor_block as anchor_block_of
from spare.protocol.hub import BundlePush
from spare.protocol.status import RejectReason

from .helpers import (
    HOST_INFO,
    MINER,
    MINER2,
    FakeGateway,
    FlakyPhone,
    anchor_block,
    bootstrap_chain,
    make_host,
    sim_phones,
    sim_verifier,
    until,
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
        assert bundle.anchor_block == anchor_block_of(bundle.attest_period, APB)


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


async def test_period_zero_anchors_at_block_one_and_verifies(tmp_path: Path) -> None:
    """A real chain's genesis block has no timestamp, so attestation period 0 anchors at block 1."""
    apb = 400  # 20 s of 0.05 s blocks: the whole test runs inside period 0
    chain, netuid = await bootstrap_chain(validators=())
    fleet = Fleet(sim_phones(None, 1), miner_hotkey=MINER.hotkey_ss58, host=HOST_INFO)
    await fleet.start()

    async def publish(bundle: AttestationBundle) -> None:
        return None

    try:
        async with MinerStore(tmp_path / "s.sqlite3") as store:
            attestor = Attestor(chain, fleet, store, signer=MINER, netuid=netuid, attest_period_blocks=apb,
                                publish=publish)
            assert await chain.current_block() < apb
            (bundle,) = await attestor.run_period(0)
        assert (bundle.attest_period, bundle.anchor_block) == (0, 1) and anchor_block_of(0, apb) == 1
        assert bundle.anchor_block_hash == await chain.block_hash(1)
        config = await sim_verifier(chain, apb=apb)
        phone = fleet.by_pub(bundle.device_pub)
        assert phone is not None
        status = StatusList.disabled_list()
        verdict = verify_bundle(bundle, config=config, anchor=await anchor_block(chain, 1), current_attest_period=0,
                                status_list=status, announced_spec=phone.spec)
        assert verdict.ok, (verdict.reasons, [v.detail for v in verdict.violations])
        commit = await chain.get_commitment(netuid, MINER.hotkey_ss58)
        assert commit is not None and parse_device_set_payload(commit.data) == (0, 1, sorted_ascii_root(
            [bundle.device_pub]))
        genesis = bundle.model_copy(update={"anchor_block": 0})  # the old rule: period 0 at the genesis block
        refused = verify_bundle(genesis, config=config, anchor=await anchor_block(chain, 0), current_attest_period=0,
                                status_list=status, announced_spec=phone.spec)
        assert RejectReason.ANCHOR in refused.reasons
    finally:
        await fleet.close()
        await chain.close()


async def test_a_refused_commitment_is_retried_within_the_period(tmp_path: Path, net: Net) -> None:
    """ROB-19: a transient pool refusal (another transaction of the hotkey raced the commitment) is retried; only a
    refusal retrying cannot fix gives the period up (test_unregistered_miner_commit_is_rejected)."""
    chain, netuid = net
    fleet = Fleet(sim_phones(None, 1), miner_hotkey=MINER.hotkey_ss58, host=HOST_INFO)
    await fleet.start()
    original = chain.commit
    attempts: list[str] = []

    async def racing(net_id: int, data: str, signer: Any) -> TxResult:
        attempts.append(data)
        if len(attempts) == 1:
            return TxResult(False, message="Priority is too low")
        return await original(net_id, data, signer)

    chain.commit = racing  # type: ignore[method-assign]

    async def publish(bundle: AttestationBundle) -> None:
        return None

    async with MinerStore(tmp_path / "s.sqlite3") as store:
        attestor = Attestor(chain, fleet, store, signer=MINER, netuid=netuid, attest_period_blocks=APB,
                            publish=publish)
        period = await chain.current_block() // APB
        await attestor.run_period(period)
        assert len(attempts) == 2 and await store.commit_for(period) is not None
        view = await chain.get_commitment(netuid, MINER.hotkey_ss58)
        assert view is not None and parse_device_set_payload(view.data) is not None
    await fleet.close()


async def test_a_refused_commitment_never_holds_back_a_phone_retry(tmp_path: Path, net: Net) -> None:
    """ROB2-4: while a refused sd1 commitment waits for its next attempt, a phone whose attestation failed at the
    start of the period is retried every retry_s (not only once the commitment landed). VAL3-3: the attempt that
    lands names every phone attested by then, once. It used to keep the first round's set, which no validator
    holding the retried phone's bundle could reproduce."""
    chain, netuid = net
    good, flaky = sim_phones(None, 2)
    fleet = Fleet([good, flaky], miner_hotkey=MINER.hotkey_ss58, host=HOST_INFO)
    await fleet.start()
    original_attest = flaky.serial_attestation
    attempts: list[int] = []

    async def fails_once(anchor_hash: str, hotkey: str) -> Any:
        attempts.append(1)
        if len(attempts) == 1:
            raise TimeoutError("StrongBox busy")
        return await original_attest(anchor_hash, hotkey)

    flaky.serial_attestation = fails_once  # type: ignore[method-assign]
    refusing = True
    refused: list[str] = []
    commits: list[str] = []
    original_commit = chain.commit

    async def commit(net_id: int, data: str, signer: Any) -> TxResult:
        if refusing:
            refused.append(data)
            return TxResult(False, message="Priority is too low")
        commits.append(data)
        return await original_commit(net_id, data, signer)

    chain.commit = commit  # type: ignore[method-assign]
    published: list[str] = []

    async def publish(bundle: AttestationBundle) -> None:
        published.append(bundle.device_pub)

    flaky_pub = fleet.phones[1].device_pub
    async with MinerStore(tmp_path / "s.sqlite3") as store:
        attestor = Attestor(chain, fleet, store, signer=MINER, netuid=netuid, attest_period_blocks=400,
                            publish=publish, retry_s=0.2)
        period = await chain.current_block() // 400
        task = asyncio.create_task(attestor.run_period(period))
        try:
            await until(lambda: attestor.bundle_for(flaky_pub or "") is not None, within=1.5)
            assert len(attempts) == 2 and not task.done() and commits == []  # the commitment is still refused
            refusing = False
            built = await asyncio.wait_for(task, 10)
        finally:
            task.cancel()
        recorded = await store.commit_for(period)
        first_round = device_set_payload(period, 1, sorted_ascii_root([fleet.phones[0].device_pub or ""]))
        both = device_set_payload(period, 2, sorted_ascii_root(published))
        assert refused[0] == first_round and sorted(published) == sorted(p.device_pub or "" for p in fleet.phones)
        assert commits == [both] and recorded is not None and recorded[0] == both
        assert sorted(b.device_pub for b in built) == sorted(published)
    await fleet.close()


async def test_attestation_survives_a_failing_store_and_readiness_shows_it(tmp_path: Path, net: Net,
                                                                          gateway: FakeGateway) -> None:
    """ROB-13: a store error (a full disk) in one period must not end attestation for the life of the host, and
    while attestation is stuck the host is not ready."""
    chain, netuid = net
    host = make_host(tmp_path / "miner", chain, netuid, gateway.url, sim_phones(None, 1))
    original = host.store.commit_for
    broken = True

    async def full_disk(period: int) -> tuple[str, int | None] | None:
        if broken:
            raise sqlite3.OperationalError("database or disk is full")
        return await original(period)

    host.store.commit_for = full_disk  # type: ignore[method-assign]
    await host.start()
    try:
        first = await chain.current_block() // APB
        await chain.wait_for_block((first + 2) * APB + 1, 20)  # two periods without a finished attestation
        assert not (await host.ready())["attest"]
        broken = False
        await host.attestor.wait_period(first + 2, 60)  # the loop recovered on its own
        assert (await host.ready())["attest"]
    finally:
        await host.stop()


async def test_the_host_refuses_a_chain_of_another_network(tmp_path: Path, net: Net, gateway: FakeGateway) -> None:
    """SEC-4: a host labelled finney on another chain, or a dev host on Finney's chain, refuses to start."""
    chain, netuid = net
    finney = make_host(tmp_path / "a", chain, netuid, gateway.url, sim_phones(None, 1), network=Network.FINNEY)
    with pytest.raises(NetworkMismatch, match="expects genesis"):
        await finney.start()

    async def public_genesis() -> str:
        return FINNEY_GENESIS

    chain.genesis_hash = public_genesis  # type: ignore[method-assign]
    dev = make_host(tmp_path / "b", chain, netuid, gateway.url, sim_phones(None, 1))
    with pytest.raises(NetworkMismatch, match="dev network"):
        await dev.start()
    assert not (tmp_path / "a" / "miner.sqlite3").exists() and not (tmp_path / "b" / "miner.sqlite3").exists()
