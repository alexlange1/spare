"""Commitments on the fake chain: rules, MaxSpace budget per epoch, latest value and history."""

from __future__ import annotations

import asyncio

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from spare.chain.fake import DEFAULT_MAX_SPACE, MIN_COMMITMENT_SPACE, FakeChain

from .helpers import Net, build_net, bundle, run_epoch

ROOT = "ab" * 32


async def test_commit_and_read_back(net: Net) -> None:
    chain, netuid = net.chain, net.netuid
    result = await chain.commit(netuid, f"sp1|1|{ROOT}", net.owner)
    assert result.success and result.block == await chain.current_block()
    latest = await chain.get_commitment(netuid, "owner-hot")
    assert latest is not None
    assert (latest.hotkey, latest.block, latest.data) == ("owner-hot", result.block, f"sp1|1|{ROOT}")
    assert await chain.get_commitment(netuid, "owner-hot", block=result.block - 1) is None
    assert await chain.get_commitment(netuid, "miner0-hot") is None


async def test_only_registered_hotkeys_may_commit(net: Net) -> None:
    refused = await net.chain.commit(net.netuid, "sd1|0|0|x", bundle("outsider"))
    assert (refused.success, refused.message) == (False, "HotKeyNotRegisteredInSubNet")
    elsewhere = await net.chain.commit(1, "sd1|0|0|x", net.miners[0])
    assert elsewhere.message == "HotKeyNotRegisteredInSubNet"


async def test_payload_is_checked_before_submission(net: Net) -> None:
    head = await net.chain.current_block()
    for bad in ("", "x" * 129, "ü"):
        with pytest.raises(ValueError):
            await net.chain.commit(net.netuid, bad, net.owner)
    assert await net.chain.current_block() == head


async def test_space_budget_is_per_epoch(chain: FakeChain) -> None:
    net = await build_net(chain)
    netuid = net.netuid
    await chain.sudo_set(netuid, "tempo", 200)
    writes = DEFAULT_MAX_SPACE // MIN_COMMITMENT_SPACE
    for i in range(writes):
        assert (await chain.commit(netuid, f"sp1|{i}|x", net.owner)).success
    over = await chain.commit(netuid, "sp1|over|x", net.owner)
    assert (over.success, over.message) == (False, "SpaceLimitExceeded")
    assert (await chain.commit(netuid, "sd1|1|1|x", net.miners[0])).success  # budgets are per hotkey
    await chain.sudo_set(netuid, "tempo", 2)
    await run_epoch(chain, netuid)
    assert (await chain.commit(netuid, "sp1|again|x", net.owner)).success


async def test_large_payloads_use_their_length(chain: FakeChain) -> None:
    net = await build_net(chain)
    await chain.sudo_set(net.netuid, "tempo", 500)
    await chain.sudo_set(net.netuid, "commitments_max_space", 300)
    assert (await chain.commit(net.netuid, "y" * 128, net.owner)).success
    assert (await chain.commit(net.netuid, "y" * 128, net.owner)).success
    assert (await chain.commit(net.netuid, "y" * 50, net.owner)).message == "SpaceLimitExceeded"


async def test_history_lists_every_block_oldest_first(net: Net) -> None:
    chain, netuid = net.chain, net.netuid
    start = await chain.current_block()
    blocks = []
    for period in range(4):
        blocks.append((await chain.commit(netuid, f"sp1|{period}|{ROOT}", net.owner)).block)
        await chain.mine(2)
    history = await chain.commitment_history(netuid, "owner-hot", start, await chain.current_block())
    assert [c.block for c in history] == blocks
    assert [c.data for c in history] == [f"sp1|{p}|{ROOT}" for p in range(4)]
    window = await chain.commitment_history(netuid, "owner-hot", blocks[1], blocks[2])
    assert [c.data for c in window] == [f"sp1|1|{ROOT}", f"sp1|2|{ROOT}"]
    pinned = await chain.get_commitment(netuid, "owner-hot", block=blocks[2] + 1)
    assert pinned is not None and pinned.block == blocks[2]
    assert await chain.commitment_history(netuid, "miner0-hot", start, blocks[-1]) == []


async def test_history_keeps_the_last_write_of_a_block() -> None:
    chain = FakeChain(block_time_s=0.05, auto_mine=True)
    await chain.connect()
    try:
        net_owner = bundle("owner")
        await chain.fund(net_owner.coldkey_ss58, 2_000 * 10**9)
        netuid = await chain.ensure_subnet(net_owner)
        first, second = await asyncio.gather(
            chain.commit(netuid, "sp1|1|a", net_owner), chain.commit(netuid, "sp1|2|b", net_owner)
        )
        assert first.block == second.block
        history = await chain.commitment_history(netuid, "owner-hot", 0, await chain.current_block())
        assert [c.data for c in history] == ["sp1|2|b"]
    finally:
        await chain.close()


@settings(max_examples=25, deadline=None)
@given(st.lists(st.tuples(st.integers(1, 128), st.integers(0, 3)), min_size=1, max_size=40))
def test_space_accounting_matches_the_pallet(writes: list[tuple[int, int]]) -> None:
    """Model check: a write succeeds iff used + max(len, 100) <= MaxSpace, usage resets every epoch."""
    asyncio.run(_check_space_accounting(writes))


async def _check_space_accounting(writes: list[tuple[int, int]]) -> None:
    chain = FakeChain()
    net = await build_net(chain, stakes=(10**9,), miners=0)
    netuid = net.netuid
    await chain.sudo_set(netuid, "tempo", 1_000)
    await chain.sudo_set(netuid, "commitments_max_space", 1_000)
    used = 0
    for length, epochs in writes:
        if epochs:
            await chain.sudo_set(netuid, "tempo", 1)
            await chain.mine(epochs)
            await chain.sudo_set(netuid, "tempo", 1_000)
            used = 0
        cost = max(length, MIN_COMMITMENT_SPACE)
        result = await chain.commit(netuid, "z" * length, net.owner)
        assert result.success == (used + cost <= 1_000)
        if result.success:
            used += cost
