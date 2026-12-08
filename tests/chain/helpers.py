"""Shared builders for the chain tests."""

from __future__ import annotations

from dataclasses import dataclass

from spare.chain.fake import FakeChain
from spare.chain.keys import KeyBundle
from spare.protocol.common import RAO_PER_TAO

TAO = RAO_PER_TAO


@dataclass(frozen=True)
class Addr:
    """Public-only key: all the fake chain reads."""

    ss58_address: str


def bundle(name: str, *, hotkey: bool = True) -> KeyBundle:
    """A key bundle with readable fake addresses (the fake chain never verifies signatures)."""
    return KeyBundle(coldkey=None, coldkeypub=Addr(f"{name}-cold"), hotkey=Addr(f"{name}-hot") if hotkey else None)


@dataclass(frozen=True)
class Net:
    """A started subnet with an owner, two staked validators and two miners."""

    chain: FakeChain
    netuid: int
    owner: KeyBundle
    validators: tuple[KeyBundle, ...]
    miners: tuple[KeyBundle, ...]


async def build_net(
    chain: FakeChain,
    *,
    stakes: tuple[int, ...] = (100 * TAO, 50 * TAO),
    miners: int = 2,
    rate_limit: int = 0,
    commit_reveal: bool = False,
) -> Net:
    """Bootstrap a subnet as ``scripts/bootstrap.py`` would, then run one epoch so permits exist."""
    owner = bundle("owner")
    validators = tuple(bundle(f"validator{i}") for i in range(len(stakes)))
    miner_keys = tuple(bundle(f"miner{i}") for i in range(miners))
    for key in (owner, *validators, *miner_keys):
        await chain.fund(key.coldkey_ss58, 5_000 * TAO)
    netuid = await chain.ensure_subnet(owner)
    for key in (*validators, *miner_keys):
        await chain.register(netuid, key)
    for key, stake in zip(validators, stakes, strict=True):
        await chain.add_stake(netuid, key, stake)
    await chain.sudo_set(netuid, "weights_set_rate_limit", rate_limit)
    await chain.sudo_set(netuid, "commit_reveal_weights_enabled", commit_reveal)
    await run_epoch(chain, netuid)
    return Net(chain, netuid, owner, validators, miner_keys)


async def run_epoch(chain: FakeChain, netuid: int) -> None:
    """Mine until the next epoch of ``netuid`` has run (and its block is sealed)."""
    tempo = (await chain.metagraph(netuid)).tempo
    await chain.mine(tempo + 1)
