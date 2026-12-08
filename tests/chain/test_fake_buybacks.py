"""Buybacks (stake burn, gamma), gamma spending, prices and emission snapshots on the fake chain."""

from __future__ import annotations

import pytest

from spare.chain import AdminError, BuybackEvent
from spare.chain.fake import DEFAULT_MINER_ALPHA_RAO_PER_BLOCK, FakeChain

from .helpers import TAO, Net, bundle

UUSD_400 = 400_000_000  # $400 per TAO


async def test_stake_burn_records_a_buyback(net: Net) -> None:
    chain, netuid = net.chain, net.netuid
    result = await chain.stake_burn(netuid, 3 * TAO, net.owner, hotkey_ss58="owner-hot", limit_price_rao=2 * TAO)
    assert result.success
    events = await chain.buyback_events(netuid, 0, await chain.current_block())
    assert events == [
        BuybackEvent("stake_burn", result.block, result.extrinsic_index, "owner-cold", "owner-hot", 3 * TAO)
    ]
    assert await chain.buyback_events(netuid, 0, result.block - 1) == []
    assert await chain.buyback_events(1, 0, result.block) == []


@pytest.mark.parametrize(
    ("netuid", "amount", "hotkey", "limit", "error"),
    [
        (0, 3 * TAO, "owner-hot", None, "CannotBurnOrRecycleOnRootSubnet"),
        (1, 3 * TAO, "owner-hot", None, "SubtokenDisabled"),
        (None, 3 * TAO, "ghost-hot", None, "HotKeyAccountNotExists"),
        (None, 1_000, "owner-hot", None, "AmountTooLow"),
        (None, 3 * TAO, "owner-hot", TAO // 2, "PriceLimitExceeded"),
        (None, 10**6 * TAO, "owner-hot", None, "NotEnoughBalanceToStake"),
    ],
)
async def test_stake_burn_failures(
    net: Net, netuid: int | None, amount: int, hotkey: str, limit: int | None, error: str
) -> None:
    target = net.netuid if netuid is None else netuid
    result = await net.chain.stake_burn(target, amount, net.owner, hotkey_ss58=hotkey, limit_price_rao=limit)
    assert (result.success, result.message) == (False, error)
    assert result.block is not None  # failed extrinsics are still included in a block
    assert await net.chain.buyback_events(net.netuid, 0, await net.chain.current_block()) == []


async def test_gamma_mint_spend_and_spent_reads(net: Net) -> None:
    chain, netuid, renter = net.chain, net.netuid, net.miners[1]
    refused = await chain.mint_gamma(netuid, renter, TAO)
    assert refused.message == "GammaDisabled"
    await chain.sudo_set(netuid, "gamma_enabled", True)
    assert (await chain.mint_gamma(netuid, renter, TAO)).message == "TaoUsdPriceUnavailable"
    await chain.sudo_set(netuid, "tao_usd_uusd", UUSD_400)
    assert await chain.tao_usd_uusd() == UUSD_400

    minted = await chain.mint_gamma(netuid, renter, TAO)
    assert minted.success and minted.data == {"gamma_units": 400 * 10**9}
    events = await chain.buyback_events(netuid, minted.block, minted.block)
    assert events == [BuybackEvent("gamma_mint", minted.block, 1, "miner1-cold", "miner1-hot", TAO)]

    unpublished = await chain.spend_gamma(netuid, "owner-hot", "miner1-hot", 10**9)
    assert (unpublished.success, unpublished.message) == (False, "ServiceDoesNotExist")
    assert (await chain.set_service(netuid, "https://gateway.spare.test/services", net.owner)).success
    before = await chain.current_block()
    spent = await chain.spend_gamma(netuid, "owner-hot", "miner1-hot", 2 * 10**9)
    assert spent.success
    assert await chain.gamma_spent(netuid, "owner-hot", "miner1-hot", before) == 0
    assert await chain.gamma_spent(netuid, "owner-hot", "miner1-hot", spent.block) == 2 * 10**9
    await chain.spend_gamma(netuid, "owner-hot", "miner1-hot", 3 * 10**9)
    assert await chain.gamma_spent(netuid, "owner-hot", "miner1-hot", await chain.current_block()) == 5 * 10**9
    too_much = await chain.spend_gamma(netuid, "owner-hot", "miner1-hot", 10**12)
    assert too_much.message == "InsufficientGammaBalance"
    no_deposit = await chain.spend_gamma(netuid, "owner-hot", "miner0-hot", 1)
    assert no_deposit.message == "GammaDepositDoesNotExist"
    assert await chain.gamma_spent(netuid, "owner-hot", "nobody", spent.block) == 0


async def test_gamma_spends_lists_every_spender_at_a_service_in_one_read(net: Net) -> None:
    chain, netuid = net.chain, net.netuid
    await chain.sudo_set(netuid, "gamma_enabled", True)
    await chain.sudo_set(netuid, "tao_usd_uusd", UUSD_400)
    assert (await chain.set_service(netuid, "https://gateway.spare.test/services", net.owner)).success
    for renter in net.miners:
        assert (await chain.mint_gamma(netuid, renter, TAO)).success
    first = await chain.spend_gamma(netuid, "owner-hot", "miner0-hot", 2 * 10**9)
    second = await chain.spend_gamma(netuid, "owner-hot", "miner1-hot", 3 * 10**9)
    assert await chain.gamma_spends(netuid, "owner-hot", first.block - 1) == {}
    assert await chain.gamma_spends(netuid, "owner-hot", first.block) == {"miner0-hot": 2 * 10**9}
    assert await chain.gamma_spends(netuid, "owner-hot", second.block) == {"miner0-hot": 2 * 10**9,
                                                                           "miner1-hot": 3 * 10**9}
    assert await chain.gamma_spends(netuid, "miner0-hot", second.block) == {}  # another service


async def test_account_nonce_counts_included_extrinsics(net: Net) -> None:
    chain, netuid = net.chain, net.netuid
    before = await chain.account_nonce("owner-cold")
    assert (await chain.stake_burn(netuid, 3 * TAO, net.owner, hotkey_ss58="owner-hot")).success
    refused = await chain.stake_burn(netuid, 1_000, net.owner, hotkey_ss58="owner-hot")
    assert not refused.success  # a failed extrinsic is included all the same and uses its nonce
    assert await chain.account_nonce("owner-cold") == before + 2
    assert await chain.account_nonce("nobody") == 0


async def test_tiny_gamma_mints_are_refused(net: Net) -> None:
    await net.chain.sudo_set(net.netuid, "gamma_enabled", True)
    await net.chain.sudo_set(net.netuid, "tao_usd_uusd", UUSD_400)
    assert (await net.chain.mint_gamma(net.netuid, net.miners[0], 100_000)).message == "AmountTooLow"


async def test_tao_usd_history_is_pinned(chain: FakeChain) -> None:
    assert await chain.tao_usd_uusd() is None
    await chain.set_tao_usd(UUSD_400)
    first = await chain.current_block()
    await chain.set_tao_usd(500_000_000)
    assert await chain.tao_usd_uusd(block=first) == UUSD_400
    assert await chain.tao_usd_uusd() == 500_000_000
    await chain.set_tao_usd(None)
    assert await chain.tao_usd_uusd() is None
    with pytest.raises(ValueError):
        await chain.set_tao_usd(0)


async def test_prices_and_emission_snapshots(net: Net) -> None:
    chain, netuid = net.chain, net.netuid
    block = await chain.current_block()
    default = await chain.emission_snapshot(netuid, block)
    assert default.tempo == 10
    assert default.miner_alpha_rao_per_tempo == DEFAULT_MINER_ALPHA_RAO_PER_BLOCK * 10
    assert default.moving_price_rao == TAO

    await chain.set_alpha_price(netuid, 2 * TAO, moving_price_rao=TAO // 10)
    await chain.set_miner_emission(netuid, 7 * TAO)
    now = await chain.current_block()
    snapshot = await chain.emission_snapshot(netuid, now)
    assert (snapshot.block, snapshot.miner_alpha_rao_per_tempo, snapshot.moving_price_rao) == (now, 7 * TAO, TAO // 10)
    assert (await chain.metagraph(netuid)).alpha_price_rao == 2 * TAO
    assert (await chain.emission_snapshot(netuid, block)).moving_price_rao == TAO
    assert (await chain.metagraph(netuid, block)).alpha_price_rao == TAO
    with pytest.raises(ValueError):
        await chain.set_alpha_price(netuid, 0)
    with pytest.raises(ValueError):
        await chain.set_miner_emission(netuid, -1)


async def test_fund_rules(chain: FakeChain) -> None:
    with pytest.raises(ValueError):
        await chain.fund("x", 0)
    owner = bundle("owner")
    await chain.fund(owner.coldkey_ss58, 999 * TAO)
    with pytest.raises(AdminError):
        await chain.ensure_subnet(owner)
