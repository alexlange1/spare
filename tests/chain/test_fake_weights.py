"""Weights, commit-reveal and the simplified Yuma epoch of the fake chain."""

from __future__ import annotations

import math
import random
from fractions import Fraction

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from spare.chain.fake import FakeChain, yuma_epoch

from .helpers import TAO, Net, build_net, bundle, run_epoch


async def test_weights_drive_incentive_and_emission(net: Net) -> None:
    chain, netuid = net.chain, net.netuid
    for validator in net.validators:
        result = await chain.set_weights(netuid, {3: 3.0, 4: 1.0}, validator)
        assert result.success and result.data == {"commit_reveal": False}
    await chain.set_miner_emission(netuid, 1_000 * TAO)
    await run_epoch(chain, netuid)
    graph = await chain.metagraph(netuid)
    miner0, miner1 = graph.by_hotkey("miner0-hot"), graph.by_hotkey("miner1-hot")
    assert math.isclose(miner0.incentive, 0.75, rel_tol=1e-4)
    assert math.isclose(miner1.incentive, 0.25, rel_tol=1e-4)
    assert miner0.emission_alpha_rao == pytest.approx(750 * TAO, rel=1e-4)
    v0, v1 = graph.by_hotkey("validator0-hot"), graph.by_hotkey("validator1-hot")
    assert v0.emission_alpha_rao + v1.emission_alpha_rao == pytest.approx(1_000 * TAO, abs=2)
    assert v0.emission_alpha_rao == pytest.approx(2 * v1.emission_alpha_rao, abs=2)
    assert v0.last_update > 0
    snapshot = await chain.emission_snapshot(netuid, graph.block)
    assert snapshot.miner_alpha_rao_per_tempo == 1_000 * TAO


async def test_minority_validator_cannot_move_consensus(net: Net) -> None:
    chain, netuid = net.chain, net.netuid
    await chain.set_weights(netuid, {3: 1.0}, net.validators[0])  # 100 TAO
    await chain.set_weights(netuid, {4: 1.0}, net.validators[1])  # 50 TAO
    await run_epoch(chain, netuid)
    graph = await chain.metagraph(netuid)
    assert graph.by_hotkey("miner0-hot").incentive == 1.0
    assert graph.by_hotkey("miner1-hot").incentive == 0.0


async def test_weight_rules(chain: FakeChain) -> None:
    net = await build_net(chain, rate_limit=5)
    netuid, validator, miner = net.netuid, net.validators[0], net.miners[0]
    assert (await chain.set_weights(netuid, {3: 1.0}, validator)).success
    too_fast = await chain.set_weights(netuid, {3: 1.0}, validator)
    assert (too_fast.success, too_fast.message) == (False, "SettingWeightsTooFast")
    await chain.mine(5)
    assert (await chain.set_weights(netuid, {3: 1.0}, validator)).success

    no_permit = await chain.set_weights(netuid, {1: 1.0}, miner)
    assert no_permit.message == "NeuronNoValidatorPermit"
    assert (await chain.set_weights(netuid, {3: 1.0}, miner)).success  # a self-weight needs no permit

    assert (await chain.set_weights(netuid, {99: 1.0}, net.validators[1])).message == "UidVecContainInvalidOne"
    await chain.sudo_set(netuid, "weights_version_key", 7)
    old = await chain.set_weights(netuid, {3: 1.0}, net.validators[1], version_key=6)
    assert old.message == "IncorrectWeightVersionKey"
    with pytest.raises(ValueError):
        await chain.set_weights(netuid, {3: -1.0}, validator)


async def test_unregistered_hotkey_cannot_set_weights(net: Net) -> None:
    result = await net.chain.set_weights(net.netuid, {1: 1.0}, bundle("nobody"))
    assert (result.success, result.message) == (False, "HotKeyNotRegisteredInSubNet")


async def test_commit_reveal_delays_weights_by_one_epoch(chain: FakeChain) -> None:
    net = await build_net(chain, commit_reveal=True)
    netuid = net.netuid
    result = await chain.set_weights(netuid, {3: 1.0}, net.validators[0])
    assert result.success and result.data["commit_reveal"] is True
    committed_at = result.block
    graph = await chain.metagraph(netuid)
    assert graph.by_hotkey("validator0-hot").last_update == committed_at  # moves at commit time
    await run_epoch(chain, netuid)
    assert (await chain.metagraph(netuid)).by_hotkey("miner0-hot").incentive == 1.0


async def test_outdated_weights_on_newly_registered_uids_are_masked(net: Net) -> None:
    chain, netuid = net.chain, net.netuid
    await chain.set_weights(netuid, {3: 1.0, 4: 1.0}, net.validators[0])
    await chain.set_weights(netuid, {3: 1.0, 4: 1.0}, net.validators[1])
    await chain.fund("new-cold", TAO)
    assert await chain.register(netuid, bundle("new")) == 5
    await run_epoch(chain, netuid)
    graph = await chain.metagraph(netuid)
    assert graph.by_hotkey("new-hot").incentive == 0.0
    assert graph.by_hotkey("miner0-hot").incentive == 0.5


def test_yuma_epoch_without_rows_pays_nobody() -> None:
    result = yuma_epoch(stakes={0: 10}, weights={}, permits={0: True}, registered_at={0: 0}, last_update={0: 0})
    assert result.incentive == {} and result.dividends == {}


@st.composite
def _epochs(draw: st.DrawFn) -> tuple[dict, dict, dict, dict, dict]:
    n = draw(st.integers(2, 7))
    uids = list(range(n))
    stakes = {u: draw(st.integers(0, 1_000)) for u in uids}
    permits = {u: draw(st.booleans()) for u in uids}
    registered = {u: draw(st.integers(0, 5)) for u in uids}
    updated = {u: draw(st.integers(0, 10)) for u in uids}
    weights = {
        u: draw(st.dictionaries(st.sampled_from(uids), st.integers(0, 65_535), max_size=n))
        for u in uids
        if draw(st.booleans())
    }
    return stakes, weights, permits, registered, updated


@settings(max_examples=150, deadline=None)
@given(_epochs(), st.randoms(use_true_random=False))
def test_yuma_epoch_properties(epoch: tuple[dict, dict, dict, dict, dict], rnd: random.Random) -> None:
    stakes, weights, permits, registered, updated = epoch
    result = yuma_epoch(stakes, weights, permits, registered, updated)
    for shares in (result.incentive, result.dividends):
        assert not shares or sum(shares.values()) == Fraction(1)
        assert all(share > 0 for share in shares.values())
    # Only permitted, staked validators earn dividends; nobody is paid for weighting itself.
    assert all(permits[v] and stakes[v] > 0 for v in result.dividends)
    # The result does not depend on the order validators and uids are listed in.
    order = list(stakes)
    rnd.shuffle(order)
    shuffled = yuma_epoch(
        {u: stakes[u] for u in order},
        {v: dict(sorted(weights[v].items(), key=lambda _: rnd.random())) for v in reversed(list(weights))},
        {u: permits[u] for u in order},
        {u: registered[u] for u in order},
        {u: updated[u] for u in order},
    )
    assert shuffled == result


@settings(max_examples=100, deadline=None)
@given(st.integers(1, 1_000), st.integers(1, 1_000), st.integers(1, 65_535))
def test_yuma_majority_decides(majority: int, minority: int, weight: int) -> None:
    if majority <= minority:
        majority, minority = minority + 1, majority
    stakes = {0: majority, 1: minority, 2: 0, 3: 0}
    result = yuma_epoch(
        stakes,
        {0: {2: weight}, 1: {3: weight}},
        {0: True, 1: True, 2: False, 3: False},
        {u: 0 for u in stakes},
        {u: 1 for u in stakes},
    )
    assert result.incentive == {2: Fraction(1)}


async def test_earned_emission_is_staked_and_brings_a_permit(net: Net) -> None:
    chain, netuid = net.chain, net.netuid
    for validator in net.validators:
        await chain.set_weights(netuid, {3: 1.0}, validator)
    await run_epoch(chain, netuid)
    earned = (await chain.metagraph(netuid)).by_hotkey("miner0-hot")
    assert earned.stake_rao > 0 and not earned.validator_permit  # permits are computed before the payout
    await run_epoch(chain, netuid)
    assert (await chain.metagraph(netuid)).by_hotkey("miner0-hot").validator_permit
