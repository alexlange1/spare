"""Integration tests of BittensorChain + BittensorAdmin against subtensor-localnet (fast blocks).

Run with ``docker run -d --rm --name spare-localnet-dev -p 9944:9944 -p 9945:9945
ghcr.io/raofoundation/subtensor-localnet:v498`` and ``pytest tests/chain -m localnet``. The tests are
idempotent on a long-running localnet (fixed dev keys, idempotent bootstrap). Where the fake chain makes a
claim about chain semantics, the same assertion runs here so the fake stays predictive.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass

import bittensor as bt
import pytest
import pytest_asyncio
from bittensor._generated import storage as st

from spare.chain import ChainUnavailable, StateUnavailable, SubnetNotFound, admin_for, chain_from_settings
from spare.chain.bittensor_adapter import BittensorChain
from spare.chain.bittensor_admin import BittensorAdmin
from spare.chain.keys import KeyBundle, dev_bundle
from spare.config import KNOWN_PUBLIC_GENESIS, Settings, load_settings

pytestmark = [pytest.mark.localnet, pytest.mark.asyncio(loop_scope="module")]

ENDPOINT = "ws://127.0.0.1:9944"
TAO = 10**9
UUSD_PER_TAO = 400_000_000


@dataclass(frozen=True)
class Localnet:
    settings: Settings
    chain: BittensorChain
    admin: BittensorAdmin
    netuid: int
    owner: KeyBundle
    validator: KeyBundle
    miner: KeyBundle


async def _wait_for_permit(chain: BittensorChain, netuid: int, hotkey: str, timeout_s: float = 60) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        neuron = (await chain.metagraph(netuid)).by_hotkey(hotkey)
        if neuron is not None and neuron.validator_permit:
            return
        await asyncio.sleep(1)
    raise AssertionError(f"{hotkey} got no validator permit within {timeout_s} s")


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def localnet() -> AsyncIterator[Localnet]:
    settings = load_settings(network="local", chain_endpoint=ENDPOINT)
    chain = chain_from_settings(settings)
    assert isinstance(chain, BittensorChain)
    try:
        await chain.connect()
    except ChainUnavailable:
        pytest.skip(f"no subtensor localnet at {ENDPOINT}")
    admin = admin_for(chain, settings)
    assert isinstance(admin, BittensorAdmin)
    owner = dev_bundle("//Spare/LocalnetTest/Owner", "//Spare/LocalnetTest/Owner/hot", settings)
    validator = dev_bundle("//Spare/LocalnetTest/Validator", "//Spare/LocalnetTest/Validator/hot", settings)
    miner = dev_bundle("//Spare/LocalnetTest/Miner", "//Spare/LocalnetTest/Miner/hot", settings)
    for key in (owner, validator, miner):
        await admin.fund(key.coldkey_ss58, 20_000 * TAO)
    netuid = await admin.ensure_subnet(owner)
    await admin.sudo_set(netuid, "admin_freeze_window", 0)
    for name, value in (
        ("weights_set_rate_limit", 0),
        ("commit_reveal_weights_enabled", False),
        ("tempo", 20),
        ("commitments_max_space", 20_000),
        ("serving_rate_limit", 0),
    ):
        await admin.sudo_set(netuid, name, value)
    assert await admin.register(netuid, validator) >= 1
    assert await admin.register(netuid, miner) >= 1
    await admin.add_stake(netuid, validator, 100 * TAO)
    await _wait_for_permit(chain, netuid, validator.hotkey_ss58)
    yield Localnet(settings, chain, admin, netuid, owner, validator, miner)
    await chain.close()


async def test_blocks_hashes_and_timestamps(localnet: Localnet) -> None:
    chain = localnet.chain
    genesis = await chain.genesis_hash()
    assert len(genesis) == 64 and genesis == genesis.lower() and not genesis.startswith("0x")
    assert genesis not in KNOWN_PUBLIC_GENESIS
    assert await chain.block_time_s() == 0.25
    head = await chain.current_block()
    assert await chain.finalized_block() <= head
    reached = await chain.wait_for_block(head + 2, timeout_s=10)
    assert reached >= head + 2
    first, second = await chain.block_timestamp_ms(head), await chain.block_timestamp_ms(head + 1)
    assert second > first > 1_700_000_000_000
    assert await chain.block_hash(head) != await chain.block_hash(head + 1)
    with pytest.raises(ChainUnavailable):
        await chain.block_hash(head + 1_000_000)
    with pytest.raises(TimeoutError):
        await chain.wait_for_block(head + 1_000_000, timeout_s=0.5)


async def test_bootstrap_is_idempotent(localnet: Localnet) -> None:
    assert await localnet.admin.ensure_subnet(localnet.owner) == localnet.netuid
    uid = await localnet.admin.register(localnet.netuid, localnet.miner)
    assert (await localnet.chain.metagraph(localnet.netuid)).uid_of(localnet.miner.hotkey_ss58) == uid


async def test_metagraph_is_pinned(localnet: Localnet) -> None:
    chain, netuid = localnet.chain, localnet.netuid
    head = await chain.current_block()
    graph = await chain.metagraph(netuid, head)
    assert graph.block == head and graph.netuid == netuid
    assert graph.owner_hotkey == localnet.owner.hotkey_ss58
    assert graph.owner_coldkey == localnet.owner.coldkey_ss58
    assert graph.uid_of(localnet.owner.hotkey_ss58) == 0
    validator = graph.by_hotkey(localnet.validator.hotkey_ss58)
    assert validator is not None and validator.validator_permit and validator.stake_rao > 0
    assert graph.alpha_price_rao > 0 and graph.tempo == 20
    with pytest.raises(SubnetNotFound):
        await chain.metagraph(250)


async def test_commitments_latest_and_history(localnet: Localnet) -> None:
    chain, netuid, owner = localnet.chain, localnet.netuid, localnet.owner
    start = await chain.current_block()
    first = await chain.commit(netuid, f"sp1|{start}|" + "ab" * 32, owner)
    second = await chain.commit(netuid, f"sp1|{start + 1}|" + "cd" * 32, owner)
    assert first.success and second.success and second.block > first.block
    latest = await chain.get_commitment(netuid, owner.hotkey_ss58)
    assert latest is not None and (latest.block, latest.data) == (second.block, f"sp1|{start + 1}|" + "cd" * 32)
    pinned = await chain.get_commitment(netuid, owner.hotkey_ss58, block=second.block - 1)
    assert pinned is not None and pinned.block == first.block
    history = await chain.commitment_history(netuid, owner.hotkey_ss58, start, await chain.current_block())
    assert [(c.block, c.data[:4]) for c in history] == [(first.block, "sp1|"), (second.block, "sp1|")]
    assert await chain.commitment_history(netuid, localnet.miner.hotkey_ss58, start, second.block) == []


async def test_commitment_rules_match_the_fake(localnet: Localnet) -> None:
    chain, admin, netuid = localnet.chain, localnet.admin, localnet.netuid
    outsider = dev_bundle("//Spare/LocalnetTest/Outsider", "//Spare/LocalnetTest/Outsider/hot", localnet.settings)
    refused = await chain.commit(netuid, "sd1|0|0|x", outsider)
    assert (refused.success, refused.message) == (False, "HotKeyNotRegisteredInSubNet")

    await admin.sudo_set(netuid, "tempo", 2_000)
    await admin.sudo_set(netuid, "commitments_max_space", 300)
    try:
        results = [await chain.commit(localnet.netuid, "y" * 128, localnet.validator) for _ in range(3)]
        assert [r.success for r in results] == [True, True, False]
        assert results[2].message == "SpaceLimitExceeded"
    finally:
        await admin.sudo_set(netuid, "commitments_max_space", 20_000)
        await admin.sudo_set(netuid, "tempo", 20)


async def test_weights_rules_match_the_fake(localnet: Localnet) -> None:
    chain, admin, netuid = localnet.chain, localnet.admin, localnet.netuid
    miner_uid = (await chain.metagraph(netuid)).uid_of(localnet.miner.hotkey_ss58)
    assert miner_uid is not None
    assert (await chain.set_weights(netuid, {miner_uid: 1.0}, localnet.validator)).success
    stranger = dev_bundle("//Spare/LocalnetTest/Outsider", "//Spare/LocalnetTest/Outsider/hot", localnet.settings)
    unregistered = await chain.set_weights(netuid, {miner_uid: 1.0}, stranger)
    assert (unregistered.success, unregistered.message) == (False, "HotKeyNotRegisteredInSubNet")
    await admin.sudo_set(netuid, "weights_set_rate_limit", 50)
    try:
        too_fast = await chain.set_weights(netuid, {miner_uid: 1.0}, localnet.validator)
        assert (too_fast.success, too_fast.message) == (False, "SettingWeightsTooFast")
    finally:
        await admin.sudo_set(netuid, "weights_set_rate_limit", 0)
    with pytest.raises(ValueError):
        await chain.set_weights(netuid, {miner_uid: -1.0}, localnet.validator)


async def test_commit_reveal_weights_are_revealed_by_the_chain(localnet: Localnet) -> None:
    chain, admin, netuid = localnet.chain, localnet.admin, localnet.netuid
    graph = await chain.metagraph(netuid)
    validator_uid = graph.uid_of(localnet.validator.hotkey_ss58)
    miner_uid = graph.uid_of(localnet.miner.hotkey_ss58)
    assert validator_uid is not None and miner_uid is not None
    await admin.sudo_set(netuid, "commit_reveal_weights_enabled", True)
    try:
        committed = await chain.set_weights(netuid, {miner_uid: 1.0, 0: 0.5}, localnet.validator)
        assert committed.success and "reveal_round" in committed.data
        deadline = time.monotonic() + 90
        expected = [(0, 32768), (miner_uid, 65535)]
        while time.monotonic() < deadline:
            row = await chain.client.query(st.SubtensorModule.Weights, [netuid, validator_uid])
            if sorted((int(u), int(w)) for u, w in row or []) == expected:
                break
            await asyncio.sleep(1)
        else:
            raise AssertionError("the timelocked commit was not revealed within 90 s (is drand reachable?)")
    finally:
        await admin.sudo_set(netuid, "commit_reveal_weights_enabled", False)


async def test_stake_burn_is_a_buyback_event(localnet: Localnet) -> None:
    chain, netuid, owner = localnet.chain, localnet.netuid, localnet.owner
    plain = await chain.stake_burn(netuid, TAO, owner, hotkey_ss58=owner.hotkey_ss58, shielded=False)
    defaulted = await chain.stake_burn(netuid, TAO, owner, hotkey_ss58=owner.hotkey_ss58)  # shield off on localnet
    assert plain.success and defaulted.success and plain.block is not None
    events = await chain.buyback_events(netuid, plain.block, await chain.current_block())
    seen = {(e.kind, e.block, e.extrinsic_index, e.signer_coldkey, e.hotkey, e.amount_rao) for e in events}
    for tx in (plain, defaulted):
        assert ("stake_burn", tx.block, tx.extrinsic_index, owner.coldkey_ss58, owner.hotkey_ss58, TAO) in seen
    refused = await chain.stake_burn(
        netuid, TAO, owner, hotkey_ss58=owner.hotkey_ss58, limit_price_rao=1, shielded=False
    )
    assert (refused.success, refused.message) == (False, "PriceLimitExceeded")


async def test_mev_shielded_stake_burn_on_fast_blocks(localnet: Localnet) -> None:
    """Records the MEV-shield behaviour: it may succeed, or the pool rejects the carrier because the 8-block
    era is anchored at a finalized head that trails the best block (retried 3 times by the adapter)."""
    shielding = BittensorChain("local", ENDPOINT, shield_transactions=True)
    await shielding.connect()
    try:
        owner = localnet.owner
        result = await shielding.stake_burn(localnet.netuid, TAO, owner, hotkey_ss58=owner.hotkey_ss58)
    finally:
        await shielding.close()
    if result.success:
        assert result.data.get("shielded") is True
        events = await localnet.chain.buyback_events(localnet.netuid, result.block, result.block)
        assert [(e.signer_coldkey, e.amount_rao) for e in events] == [(owner.coldkey_ss58, TAO)]
    else:
        assert result.message in {"AncientBirthBlock", "BadProof"}


async def test_gamma_mint_spend_and_reads(localnet: Localnet) -> None:
    chain, admin, netuid = localnet.chain, localnet.admin, localnet.netuid
    renter, service = localnet.miner, localnet.owner
    await admin.sudo_set(netuid, "gamma_enabled", True)
    await admin.sudo_set(netuid, "tao_usd_uusd", UUSD_PER_TAO)
    assert await chain.tao_usd_uusd() == UUSD_PER_TAO
    minted = await admin.mint_gamma(netuid, renter, TAO)
    assert minted.success, minted.message
    assert minted.block is not None
    events = await chain.buyback_events(netuid, minted.block, minted.block)
    assert [(e.kind, e.signer_coldkey, e.hotkey, e.amount_rao) for e in events] == [
        ("gamma_mint", renter.coldkey_ss58, renter.hotkey_ss58, TAO)
    ]
    published = await chain.set_service(netuid, "http://127.0.0.1:8710/.well-known/services", service)
    assert published.success, published.message
    before = await chain.gamma_spent(netuid, service.hotkey_ss58, renter.hotkey_ss58, await chain.current_block())
    spend = bt.SpendGamma(netuid=netuid, service_hotkey_ss58=service.hotkey_ss58, amount_gamma="2")
    spent = await chain.submit(lambda: chain.client.execute(spend, renter, wait_for_finalization=True))
    assert spent.success, spent.message
    finalized = await chain.finalized_block()
    assert finalized >= spent.block
    after = await chain.gamma_spent(netuid, service.hotkey_ss58, renter.hotkey_ss58, finalized)
    assert after - before == 2 * 10**9
    assert (await chain.gamma_spends(netuid, service.hotkey_ss58, finalized))[renter.hotkey_ss58] == after
    assert await chain.account_nonce(renter.coldkey_ss58) > 0


async def test_serving_and_service(localnet: Localnet) -> None:
    chain, netuid = localnet.chain, localnet.netuid
    served = await chain.serve_endpoint(netuid, "10.1.2.3", 8730, localnet.miner)
    assert served.success, served.message
    graph = await chain.metagraph(netuid)
    assert graph.by_hotkey(localnet.miner.hotkey_ss58).axon == "10.1.2.3:8730"
    url = "http://127.0.0.1:8710/.well-known/services"
    assert (await chain.set_service(netuid, url, localnet.owner)).success
    stored = await chain.client.query(("SubtensorModule", "Services"), [netuid, localnet.owner.hotkey_ss58])
    assert stored is not None


async def test_emission_snapshot(localnet: Localnet) -> None:
    head = await localnet.chain.current_block()
    snapshot = await localnet.chain.emission_snapshot(localnet.netuid, head)
    assert snapshot.block == head and snapshot.tempo == 20
    assert snapshot.miner_alpha_rao_per_tempo > 0
    assert snapshot.moving_price_rao >= 0


async def test_old_state_is_pruned_on_localnet(localnet: Localnet) -> None:
    head = await localnet.chain.current_block()
    if head < 400:
        pytest.skip("localnet too young to have pruned state")
    with pytest.raises(StateUnavailable):
        await localnet.chain.get_commitment(localnet.netuid, localnet.owner.hotkey_ss58, block=1)
    assert len(await localnet.chain.block_hash(1)) == 64


async def test_refusals_carry_the_same_names_as_on_the_fake(localnet: Localnet) -> None:
    """Every refusal the fake chain models, provoked on localnet: the error names must be identical."""
    chain, admin, netuid = localnet.chain, localnet.admin, localnet.netuid
    graph = await chain.metagraph(netuid)
    validator_uid = graph.uid_of(localnet.validator.hotkey_ss58)
    assert validator_uid is not None
    outsider = dev_bundle("//Spare/LocalnetTest/Outsider", "//Spare/LocalnetTest/Outsider/hot", localnet.settings)
    fresh = dev_bundle("//Spare/LocalnetTest/Fresh", "//Spare/LocalnetTest/Fresh/hot", localnet.settings)
    await admin.fund(outsider.coldkey_ss58, 10 * TAO)
    await admin.fund(fresh.coldkey_ss58, 10 * TAO)
    await admin.register(netuid, fresh)  # never weighted, so it never earns stake or a permit
    observed = {
        "unstaked neuron weights a validator": (await chain.set_weights(netuid, {validator_uid: 1.0}, fresh)).message,
        "weights on a missing uid": (await chain.set_weights(netuid, {250: 1.0}, localnet.validator)).message,
        "outsider serves": (await chain.serve_endpoint(netuid, "10.9.9.9", 9000, outsider)).message,
        "unstaked neuron publishes a service": (await chain.set_service(netuid, "http://10.0.0.1/s", fresh)).message,
    }
    await admin.sudo_set(netuid, "weights_version_key", 7)
    try:
        observed["old version key"] = (
            await chain.set_weights(netuid, {0: 1.0}, localnet.validator, version_key=6)
        ).message
    finally:
        await admin.sudo_set(netuid, "weights_version_key", 0)
    await admin.sudo_set(netuid, "serving_rate_limit", 50)
    try:
        await chain.serve_endpoint(netuid, "10.1.2.3", 8730, localnet.miner)
        observed["serving twice"] = (await chain.serve_endpoint(netuid, "10.1.2.4", 8730, localnet.miner)).message
    finally:
        await admin.sudo_set(netuid, "serving_rate_limit", 0)
    assert observed == {
        "unstaked neuron weights a validator": "NeuronNoValidatorPermit",
        "weights on a missing uid": "UidVecContainInvalidOne",
        "outsider serves": "HotKeyNotRegisteredInNetwork",
        "unstaked neuron publishes a service": "NeuronNoValidatorPermit",
        "old version key": "IncorrectWeightVersionKey",
        "serving twice": "ServingRateLimitExceeded",
    }
