"""Subnet bootstrap (ChainAdmin), validator permits and serving on the fake chain."""

from __future__ import annotations

import pytest

from spare.chain import AdminError
from spare.chain.fake import NETWORK_REGISTRATION_COST_RAO, FakeChain
from spare.chain.keys import KeyBundle

from .helpers import TAO, Addr, Net, build_net, bundle, run_epoch


async def test_first_subnet_is_netuid_2_and_ensure_is_idempotent(chain: FakeChain) -> None:
    owner = bundle("owner")
    await chain.fund(owner.coldkey_ss58, NETWORK_REGISTRATION_COST_RAO)
    netuid = await chain.ensure_subnet(owner)
    assert netuid == 2
    assert await chain.ensure_subnet(owner) == 2
    graph = await chain.metagraph(netuid)
    assert (graph.owner_hotkey, graph.owner_coldkey) == ("owner-hot", "owner-cold")
    assert [n.hotkey for n in graph.neurons] == ["owner-hot"]
    assert graph.tempo == 10

    other = bundle("other")
    await chain.fund(other.coldkey_ss58, NETWORK_REGISTRATION_COST_RAO)
    assert await chain.ensure_subnet(other) == 3


async def test_subnet_registration_needs_the_lock_cost(chain: FakeChain) -> None:
    owner = bundle("poor")
    await chain.fund(owner.coldkey_ss58, NETWORK_REGISTRATION_COST_RAO - 1)
    with pytest.raises(AdminError) as excinfo:
        await chain.ensure_subnet(owner)
    assert excinfo.value.name == "NotEnoughBalanceToStake"


async def test_register_assigns_uids_and_is_idempotent(net: Net) -> None:
    chain, netuid = net.chain, net.netuid
    graph = await chain.metagraph(netuid)
    assert [n.uid for n in graph.neurons] == [0, 1, 2, 3, 4]
    assert graph.uid_of("miner1-hot") == 4
    assert await chain.register(netuid, net.miners[1]) == 4


async def test_hotkey_belongs_to_one_coldkey(net: Net) -> None:
    thief = KeyBundle(coldkey=None, coldkeypub=Addr("thief-cold"), hotkey=net.miners[0].hotkey)
    await net.chain.fund("thief-cold", 10 * TAO)
    with pytest.raises(AdminError) as excinfo:
        await net.chain.register(1, thief)
    assert excinfo.value.name == "NonAssociatedColdKey"


async def test_permits_go_to_the_top_staked_neurons_at_the_epoch(chain: FakeChain) -> None:
    net = await build_net(chain, stakes=(100 * TAO, 50 * TAO, 10 * TAO))
    graph = await chain.metagraph(net.netuid)
    assert [n.validator_permit for n in graph.neurons] == [False, True, True, True, False, False]
    assert graph.by_hotkey("validator0-hot").stake_rao == 100 * TAO

    await chain.sudo_set(net.netuid, "max_allowed_validators", 2)
    await chain.add_stake(net.netuid, net.miners[0], 60 * TAO)
    before = await chain.metagraph(net.netuid)
    assert not before.by_hotkey("miner0-hot").validator_permit  # permits change only at the epoch
    await run_epoch(chain, net.netuid)
    after = await chain.metagraph(net.netuid)
    assert {n.hotkey for n in after.neurons if n.validator_permit} == {"validator0-hot", "miner0-hot"}


async def test_add_stake_rules(net: Net) -> None:
    outsider = bundle("outsider")
    await net.chain.fund(outsider.coldkey_ss58, TAO)
    with pytest.raises(AdminError, match="HotKeyNotRegisteredInSubNet"):
        await net.chain.add_stake(net.netuid, outsider, TAO // 2)
    with pytest.raises(AdminError, match="AmountTooLow"):
        await net.chain.add_stake(net.netuid, net.miners[0], 1_000)
    with pytest.raises(AdminError, match="NotEnoughBalanceToStake"):
        await net.chain.add_stake(net.netuid, net.miners[0], 10_000 * TAO)


async def test_sudo_set_validates_names_and_values(net: Net) -> None:
    with pytest.raises(ValueError):
        await net.chain.sudo_set(net.netuid, "no_such_parameter", 1)
    with pytest.raises(AdminError, match="InvalidValue"):
        await net.chain.sudo_set(net.netuid, "tempo", 0)
    with pytest.raises(AdminError, match="SubnetNotExists"):
        await net.chain.sudo_set(99, "tempo", 5)
    await net.chain.sudo_set(net.netuid, "tempo", 4)
    assert (await net.chain.metagraph(net.netuid)).tempo == 4
    await net.chain.sudo_set(net.netuid, "admin_freeze_window", 0)


async def test_tempo_change_restarts_the_epoch_cycle(net: Net) -> None:
    chain, netuid = net.chain, net.netuid
    await chain.sudo_set(netuid, "tempo", 3)
    changed_at = await chain.current_block()
    await chain.add_stake(netuid, net.miners[0], 500 * TAO)
    await chain.mine(changed_at + 2 - await chain.current_block())
    assert not (await chain.metagraph(netuid)).by_hotkey("miner0-hot").validator_permit
    await chain.mine(1)
    assert (await chain.metagraph(netuid)).by_hotkey("miner0-hot").validator_permit


async def test_metagraph_reads_are_pinned_to_the_block(net: Net) -> None:
    chain, netuid = net.chain, net.netuid
    block = await chain.current_block()
    await chain.add_stake(netuid, net.validators[1], 25 * TAO)
    then = await chain.metagraph(netuid, block=block)
    now = await chain.metagraph(netuid)
    assert then.block == block
    assert then.by_hotkey("validator1-hot").stake_rao == 50 * TAO
    assert now.by_hotkey("validator1-hot").stake_rao == 75 * TAO


async def test_serve_endpoint_and_rate_limit(net: Net) -> None:
    chain, netuid, miner = net.chain, net.netuid, net.miners[0]
    served = await chain.serve_endpoint(netuid, "10.1.2.3", 8730, miner)
    assert served.success
    assert (await chain.metagraph(netuid)).by_hotkey("miner0-hot").axon == "10.1.2.3:8730"
    again = await chain.serve_endpoint(netuid, "10.1.2.4", 8730, miner)
    assert (again.success, again.message) == (False, "ServingRateLimitExceeded")
    await chain.sudo_set(netuid, "serving_rate_limit", 0)
    assert (await chain.serve_endpoint(netuid, "2001:db8::7", 9000, miner)).success
    assert (await chain.metagraph(netuid)).by_hotkey("miner0-hot").axon == "[2001:db8::7]:9000"
    stranger = await chain.serve_endpoint(netuid, "10.0.0.9", 1, bundle("stranger"))
    assert stranger.message == "HotKeyNotRegisteredInNetwork"
    with pytest.raises(ValueError):
        await chain.serve_endpoint(netuid, "999.1.1.1", 80, miner)


async def test_set_service_needs_owner_or_permit(net: Net) -> None:
    chain, netuid = net.chain, net.netuid
    url = "http://127.0.0.1:8710/.well-known/services"
    assert (await chain.set_service(netuid, url, net.owner)).success
    assert await chain.service_url(netuid, "owner-hot") == url
    assert (await chain.set_service(netuid, url, net.validators[0])).success
    refused = await chain.set_service(netuid, url, net.miners[0])
    assert (refused.success, refused.message) == (False, "NeuronNoValidatorPermit")
    assert (await chain.set_service(netuid, "", net.owner)).success
    assert await chain.service_url(netuid, "owner-hot") is None
    with pytest.raises(ValueError):
        await chain.set_service(netuid, "ftp://nope.test", net.owner)


async def test_refusals_carry_the_names_localnet_reports(net: Net) -> None:
    """The fake half of ``test_localnet.py::test_refusals_carry_the_same_names_as_on_the_fake``."""
    chain, netuid = net.chain, net.netuid
    await chain.fund("fresh-cold", 10 * TAO)
    fresh = bundle("fresh")
    await chain.register(netuid, fresh)
    observed = {
        "unstaked neuron weights a validator": (await chain.set_weights(netuid, {1: 1.0}, fresh)).message,
        "weights on a missing uid": (await chain.set_weights(netuid, {250: 1.0}, net.validators[0])).message,
        "outsider serves": (await chain.serve_endpoint(netuid, "10.9.9.9", 9000, bundle("outsider"))).message,
        "unstaked neuron publishes a service": (await chain.set_service(netuid, "http://10.0.0.1/s", fresh)).message,
    }
    await chain.sudo_set(netuid, "weights_version_key", 7)
    observed["old version key"] = (await chain.set_weights(netuid, {0: 1.0}, net.validators[0], version_key=6)).message
    await chain.serve_endpoint(netuid, "10.1.2.3", 8730, net.miners[0])
    observed["serving twice"] = (await chain.serve_endpoint(netuid, "10.1.2.4", 8730, net.miners[0])).message
    assert observed == {
        "unstaked neuron weights a validator": "NeuronNoValidatorPermit",
        "weights on a missing uid": "UidVecContainInvalidOne",
        "outsider serves": "HotKeyNotRegisteredInNetwork",
        "unstaked neuron publishes a service": "NeuronNoValidatorPermit",
        "old version key": "IncorrectWeightVersionKey",
        "serving twice": "ServingRateLimitExceeded",
    }
