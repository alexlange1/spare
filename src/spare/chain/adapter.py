"""The only door to the chain (D10).

Components never import ``bittensor`` directly; they use a :class:`ChainAdapter`:

* :mod:`spare.chain.bittensor_adapter` — localnet, testnet, finney (bittensor 11.3.8).
* :mod:`spare.chain.fake` — :class:`FakeChain` in process (``memory://``) and :class:`RemoteFakeChain`
  talking to the ``spare-fakechain`` server, so a multi-process demo shares one fake chain.

Conventions: amounts are integer rao (1 TAO = 1e9 rao), prices are integers (rao per alpha, micro-USD per
TAO), block hashes are 64 lower-case hex chars without ``0x``. Reads that feed scoring take an explicit
``block`` so honest validators read identical state. Read methods raise :class:`ChainUnavailable` or
:class:`StateUnavailable` and never return partial data. Transaction methods raise
:class:`ChainUnavailable` on transport failure and return ``TxResult(success=False, message=<pallet error
name>)`` on dispatch errors (e.g. ``SpaceLimitExceeded``). ``stake_burn`` spends, so a failure that names no
error (no pallet error, no classified code: e.g. a shielded burn whose inner extrinsic could not be followed after its
carrier landed) raises :class:`ChainUnavailable` too; a caller treats every failure that does not prove the burn was
never included as an unknown outcome and reconciles it with chain reads before sending it again.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Protocol, runtime_checkable

from .keys import KeyBundle


class ChainError(Exception):
    """Base class for chain failures."""


class ChainUnavailable(ChainError):
    """Transport or RPC failure. Retry with backoff."""


class StateUnavailable(ChainError):
    """Historic state was pruned on this node."""


@dataclass(frozen=True)
class NeuronView:
    uid: int
    hotkey: str
    coldkey: str
    validator_permit: bool
    stake_rao: int  # total stake in TAO-equivalent rao
    incentive: float  # 0..1 (display and tests only)
    emission_alpha_rao: int  # last epoch emission, alpha units (rao precision)
    last_update: int  # block of the last weight set (or commit)
    axon: str | None = None  # "ip:port" or None


@dataclass(frozen=True)
class MetagraphView:
    netuid: int
    block: int
    owner_hotkey: str
    owner_coldkey: str
    tempo: int
    alpha_price_rao: int  # rao of TAO per 1 alpha (1e9 rao precision)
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
    block: int  # block in which the commitment was included
    data: str


@dataclass(frozen=True)
class BuybackEvent:
    """A buy-and-burn of the subnet token: ``stake_burn`` (AddStakeBurn) or ``gamma_mint`` (GammaMinted)."""

    kind: Literal["stake_burn", "gamma_mint"]
    block: int
    extrinsic_index: int
    signer_coldkey: str
    hotkey: str
    amount_rao: int  # TAO spent


@dataclass(frozen=True)
class EmissionSnapshot:
    """Emission facts at one block, enough to compute the TAO value of miner emission over a window."""

    block: int
    tempo: int
    miner_alpha_rao_per_tempo: int  # alpha (rao precision) paid to miners each epoch
    moving_price_rao: int  # EMA alpha price, rao of TAO per alpha


@runtime_checkable
class ChainAdapter(Protocol):
    """Async chain access used by the gateway, miner hosts, validators and scripts."""

    network: str

    async def connect(self) -> None: ...

    async def close(self) -> None: ...

    async def genesis_hash(self) -> str: ...

    async def current_block(self) -> int: ...

    async def finalized_block(self) -> int: ...

    async def block_hash(self, block: int) -> str: ...

    async def block_timestamp_ms(self, block: int) -> int: ...

    async def wait_for_block(self, block: int, timeout_s: float) -> int:
        """Return once the chain head is >= ``block`` (returns the head). Raises TimeoutError."""
        ...

    async def block_time_s(self) -> float: ...

    async def metagraph(self, netuid: int, block: int | None = None) -> MetagraphView: ...

    async def set_weights(
        self, netuid: int, weights: dict[int, float], signer: KeyBundle, version_key: int = 0
    ) -> TxResult:
        """Signed by ``signer.hotkey``. Uses commit-reveal automatically when the subnet has it on."""
        ...

    async def commit(self, netuid: int, data: str, signer: KeyBundle) -> TxResult:
        """``Commitments.set_commitment`` signed by ``signer.hotkey`` (ASCII ``data`` up to 128 bytes)."""
        ...

    async def get_commitment(self, netuid: int, hotkey: str, block: int | None = None) -> CommitmentView | None:
        """Latest commitment of ``hotkey`` as of ``block`` (or the head)."""
        ...

    async def commitment_history(
        self, netuid: int, hotkey: str, from_block: int, to_block: int
    ) -> list[CommitmentView]:
        """Every commitment ``hotkey`` wrote in ``[from_block, to_block]``, oldest first (events or archive)."""
        ...

    async def stake_burn(
        self, netuid: int, amount_rao: int, signer: KeyBundle, *, hotkey_ss58: str,
        limit_price_rao: int | None = None, shielded: bool = True,
    ) -> TxResult:
        """Buy alpha with TAO and burn it atomically (``add_stake_burn``), signed by ``signer.coldkey``. A failure
        that names no error raises :class:`ChainUnavailable` (see the module docstring)."""
        ...

    @property
    def stake_burn_nonces(self) -> int:
        """How many of the signer's account nonces one ``stake_burn`` (``shielded=True``) uses once included: 2 when
        it is MEV-shielded (the shield's carrier, then the burn itself), else 1. Settled by the nonce, a burn counts
        as included only once all of them are used: a shielded burn whose carrier alone landed never burned."""
        ...

    async def buyback_events(self, netuid: int, from_block: int, to_block: int) -> list[BuybackEvent]: ...

    async def emission_snapshot(self, netuid: int, block: int) -> EmissionSnapshot: ...

    async def tao_usd_uusd(self, block: int | None = None) -> int | None:
        """Micro-USD per TAO from the chain oracle at ``block``, or None if there is no oracle."""
        ...

    async def gamma_spent(self, netuid: int, service_hotkey: str, hotkey: str, block: int) -> int:
        """Cumulative gamma units ``hotkey`` spent at ``service_hotkey`` (read at a finalized block)."""
        ...

    async def gamma_spends(self, netuid: int, service_hotkey: str, block: int) -> dict[str, int]:
        """Cumulative gamma units every hotkey that ever spent at ``service_hotkey`` has spent there, by hotkey,
        read at ``block`` in one query (``GammaSpent`` iterated under the ``(netuid, service_hotkey)`` prefix)."""
        ...

    async def account_nonce(self, ss58: str) -> int:
        """The account's nonce at the head: how many of its extrinsics are included so far (failed ones too)."""
        ...

    async def serve_endpoint(self, netuid: int, ip: str, port: int, signer: KeyBundle) -> TxResult:
        """Publish ``ip:port`` for ``signer.hotkey`` (``ServeAxon``)."""
        ...

    async def set_service(self, netuid: int, url: str, signer: KeyBundle) -> TxResult:
        """Publish the owner's service URL (``SetService``), coldkey-signed."""
        ...
