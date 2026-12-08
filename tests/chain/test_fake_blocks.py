"""Block production, hashes, timestamps, finality, waits, availability and pruning of the fake chain."""

from __future__ import annotations

import asyncio

import pytest

from spare.chain import ChainAdapter, ChainAdmin, ChainUnavailable, StateUnavailable, SubnetNotFound
from spare.chain.fake import GENESIS_TIME_MS, FakeChain, FakeChainControl, genesis_hash_for, shared_fake_chain
from spare.config import KNOWN_PUBLIC_GENESIS

from .helpers import TAO, bundle


def test_fake_chain_implements_the_contracts() -> None:
    chain = FakeChain()
    assert isinstance(chain, ChainAdapter)
    assert isinstance(chain, ChainAdmin)
    assert isinstance(chain, FakeChainControl)
    assert chain.network == "mock"


async def test_genesis_is_deterministic_and_never_public(chain: FakeChain) -> None:
    genesis = await chain.genesis_hash()
    assert genesis == genesis_hash_for("spare-fakechain") == await chain.block_hash(0)
    assert len(genesis) == 64 and genesis == genesis.lower()
    assert genesis not in KNOWN_PUBLIC_GENESIS
    assert genesis_hash_for("other") != genesis


async def test_block_hashes_are_deterministic_and_chained() -> None:
    async def run() -> list[str]:
        chain = FakeChain()
        await chain.fund("someone", TAO)
        await chain.mine(3)
        return [await chain.block_hash(b) for b in range(await chain.current_block() + 1)]

    first, second = await run(), await run()
    assert first == second
    assert len(set(first)) == len(first) == 5


async def test_block_hash_depends_on_contents() -> None:
    a, b = FakeChain(), FakeChain()
    await a.fund("alice", TAO)
    await b.fund("bob", TAO)
    assert await a.block_hash(1) != await b.block_hash(1)


async def test_synthetic_timestamps_follow_the_block_time(chain: FakeChain) -> None:
    await chain.mine(2)
    await chain.set_block_time(1.5)
    await chain.mine(1)
    stamps = [await chain.block_timestamp_ms(b) for b in range(4)]
    assert stamps == [GENESIS_TIME_MS, GENESIS_TIME_MS + 250, GENESIS_TIME_MS + 500, GENESIS_TIME_MS + 2000]
    assert await chain.block_time_s() == 1.5


async def test_clock_timestamps_strictly_increase() -> None:
    chain = FakeChain(clock=lambda: 1_000)
    await chain.mine(3)
    assert [await chain.block_timestamp_ms(b) for b in range(4)] == [1_000, 1_001, 1_002, 1_003]


async def test_finality_trails_the_head(chain: FakeChain) -> None:
    assert await chain.finalized_block() == 0
    await chain.mine(5)
    assert await chain.finalized_block() == 3
    await chain.set_finality_lag(0)
    assert await chain.finalized_block() == 5


async def test_future_blocks_are_unavailable(chain: FakeChain) -> None:
    with pytest.raises(ChainUnavailable):
        await chain.block_hash(1)
    with pytest.raises(ChainUnavailable):
        await chain.metagraph(2, block=5)


async def test_instant_seal_puts_each_transaction_in_its_own_block(chain: FakeChain) -> None:
    first = await chain.fund("a", TAO)
    head = await chain.current_block()
    await chain.fund("b", TAO)
    assert first is None
    assert await chain.current_block() == head + 1


async def test_wait_for_block_returns_or_times_out(chain: FakeChain) -> None:
    waiter = asyncio.create_task(chain.wait_for_block(3, timeout_s=5))
    await asyncio.sleep(0)
    await chain.mine(3)
    assert await waiter == 3
    assert await chain.wait_for_block(1, timeout_s=0.01) == 3
    with pytest.raises(TimeoutError):
        await chain.wait_for_block(10, timeout_s=0.05)


async def test_auto_mining_includes_transactions_in_the_next_block() -> None:
    chain = FakeChain(block_time_s=0.02, auto_mine=True)
    await chain.connect()
    try:
        owner = bundle("owner")
        results = await asyncio.gather(chain.fund(owner.coldkey_ss58, 2_000 * TAO), chain.fund("x", TAO))
        assert results == [None, None]
        head = await chain.wait_for_block(5, timeout_s=2)
        assert head >= 5
        netuid = await chain.ensure_subnet(owner)
        assert netuid == 2
    finally:
        await chain.close()


async def test_concurrent_transactions_share_a_block_when_auto_mining() -> None:
    chain = FakeChain(block_time_s=0.05, auto_mine=True)
    await chain.connect()
    try:
        net_owner = bundle("owner")
        await chain.fund(net_owner.coldkey_ss58, 2_000 * TAO)
        netuid = await chain.ensure_subnet(net_owner)
        await chain.sudo_set(netuid, "commitments_max_space", 10_000)
        first, second = await asyncio.gather(
            chain.commit(netuid, "sp1|1|a", net_owner),
            chain.stake_burn(netuid, TAO, net_owner, hotkey_ss58="owner-hot"),
        )
        assert first.success and second.success
        assert first.block == second.block
        assert {first.extrinsic_index, second.extrinsic_index} == {1, 2}
    finally:
        await chain.close()


async def test_close_fails_transactions_waiting_for_a_block() -> None:
    chain = FakeChain(block_time_s=60, auto_mine=True)
    await chain.connect()
    pending = asyncio.create_task(chain.fund("x", TAO))
    await asyncio.sleep(0.01)
    await chain.close()
    with pytest.raises(ChainUnavailable):
        await pending


async def test_unavailable_chain_refuses_reads_and_writes_but_controls_work(chain: FakeChain) -> None:
    await chain.set_unavailable(True)
    for call in (chain.current_block(), chain.genesis_hash(), chain.fund("x", TAO), chain.wait_for_block(5, 1)):
        with pytest.raises(ChainUnavailable):
            await call
    await chain.set_tao_usd(400_000_000)
    assert await chain.mine(2) == 3
    await chain.set_unavailable(False)
    assert await chain.current_block() == 3
    assert await chain.tao_usd_uusd() == 400_000_000


async def test_state_pruning_spares_hashes_and_timestamps(chain: FakeChain) -> None:
    await chain.set_tao_usd(1)
    await chain.mine(10)
    await chain.set_state_pruning(4)
    with pytest.raises(StateUnavailable):
        await chain.tao_usd_uusd(block=2)
    with pytest.raises(StateUnavailable):
        await chain.buyback_events(2, 0, 11)
    assert await chain.tao_usd_uusd(block=7) == 1
    assert len(await chain.block_hash(1)) == 64
    assert await chain.block_timestamp_ms(1) > 0
    await chain.set_state_pruning(None)
    assert await chain.tao_usd_uusd(block=1) == 1


async def test_unknown_subnet_raises_subnet_not_found(chain: FakeChain) -> None:
    with pytest.raises(SubnetNotFound):
        await chain.metagraph(7)
    with pytest.raises(SubnetNotFound):
        await chain.set_alpha_price(7, TAO)


async def test_localnet_layout_root_and_subnet_one_exist(chain: FakeChain) -> None:
    root = await chain.metagraph(0)
    assert root.neurons == () and root.netuid == 0
    assert (await chain.metagraph(1)).neurons == ()


def test_shared_fake_chain_is_one_instance_per_endpoint() -> None:
    first = shared_fake_chain("memory://shared-test")
    assert shared_fake_chain("memory://shared-test") is first
    assert shared_fake_chain("memory://other-test") is not first


@pytest.mark.parametrize("bad", [0.0, -1.0])
async def test_block_time_must_be_positive(bad: float) -> None:
    with pytest.raises(ValueError):
        FakeChain(block_time_s=bad)
    with pytest.raises(ValueError):
        await FakeChain().set_block_time(bad)
