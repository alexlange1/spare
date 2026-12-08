"""The only door to the chain (D10).

Components never import ``bittensor`` directly; they use a :class:`ChainAdapter`. There are two
implementations: :mod:`spare.chain.bittensor_adapter` (localnet, testnet, finney) and
:mod:`spare.chain.fake` (in-memory, for unit and integration tests).

Amounts on the wire are integer rao (1 TAO = 1e9 rao). Block hashes are 64 lower-case hex chars
without ``0x``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from .keys import KeyBundle


@dataclass(frozen=True)
class NeuronView:
    uid: int
    hotkey: str
    coldkey: str
    validator_permit: bool
    stake_tao: float
    incentive: float
    emission_tao: float
    axon: str | None = None  # "ip:port" or None


@dataclass(frozen=True)
class MetagraphView:
    netuid: int
    block: int
    owner_hotkey: str
    owner_coldkey: str
    alpha_price_tao: float
    neurons: tuple[NeuronView, ...]

    def by_hotkey(self, hotkey: str) -> NeuronView | None:
        for n in self.neurons:
            if n.hotkey == hotkey:
                return n
        return None

    def uid_of(self, hotkey: str) -> int | None:
        n = self.by_hotkey(hotkey)
        return None if n is None else n.uid


@dataclass(frozen=True)
class TxResult:
    success: bool
    block: int | None = None
    extrinsic_index: int | None = None
    message: str = ""
    data: dict = field(default_factory=dict)


@dataclass(frozen=True)
class CommitmentView:
    hotkey: str
    block: int
    data: str


@dataclass(frozen=True)
class BuybackEvent:
    """A buy-and-burn of the subnet token: ``stake_burn`` (AddStakeBurn) or ``gamma_mint``."""

    kind: str
    block: int
    extrinsic_index: int
    signer_coldkey: str
    hotkey: str
    amount_rao: int


@runtime_checkable
class ChainAdapter(Protocol):
    """Async chain access used by the gateway, miner hosts, validators and scripts."""

    network: str

    async def connect(self) -> None: ...

    async def close(self) -> None: ...

    async def genesis_hash(self) -> str: ...

    async def current_block(self) -> int: ...

    async def block_hash(self, block: int) -> str: ...

    async def block_time_s(self) -> float: ...

    async def metagraph(self, netuid: int) -> MetagraphView: ...

    async def set_weights(
        self, netuid: int, weights: dict[int, float], signer: KeyBundle, version_key: int = 0
    ) -> TxResult: ...

    async def commit(self, netuid: int, data: str, signer: KeyBundle) -> TxResult:
        """``Commitments.set_commitment`` signed by ``signer.hotkey`` (ASCII ``data`` up to 128 bytes)."""
        ...

    async def get_commitment(self, netuid: int, hotkey: str, block: int | None = None) -> CommitmentView | None: ...

    async def stake_burn(self, netuid: int, amount_rao: int, signer: KeyBundle) -> TxResult:
        """Buy alpha with TAO and burn it atomically (``add_stake_burn``), signed by ``signer.coldkey``."""
        ...

    async def buyback_events(self, netuid: int, from_block: int, to_block: int) -> list[BuybackEvent]: ...

    async def miner_emission_rao(self, netuid: int, from_block: int, to_block: int) -> int:
        """TAO value (rao) of the emission paid to miners of ``netuid`` over the block range (estimate)."""
        ...

    async def tao_usd(self) -> float | None:
        """TAO/USD from the chain oracle, or None if unavailable."""
        ...

    async def serve_endpoint(self, netuid: int, ip: str, port: int, signer: KeyBundle) -> TxResult: ...
