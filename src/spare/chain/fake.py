"""In-memory fake chain: :class:`FakeChain` implements ``ChainAdapter``, ``ChainAdmin`` and
:class:`FakeChainControl`.

It mirrors the subtensor semantics Spare depends on, closely enough that tests on the fake predict
``subtensor-localnet``:

* **Blocks.** Extrinsics go into a pending block (index 0 is the timestamp inherent, user extrinsics start
  at 1) and their changes become visible once that block is sealed. Without auto-mining every transaction
  seals its own block at once (instant seal); with auto-mining (``connect()`` starts it when
  ``auto_mine=True``) transactions wait for the next block, produced every ``block_time_s``. Epochs run at
  the start of a block (``on_initialize``), as on chain. Block hashes are SHA-256 over the parent hash,
  number, timestamp and extrinsics, from a genesis hash derived from ``seed`` (never a public genesis).
  Timestamps come from ``clock`` (wall clock ms, kept strictly increasing) or, without one, from a
  synthetic clock that starts at 2026-01-01 and advances one block time per block (deterministic).
* **State.** Every read that takes ``block`` answers from block-keyed history, so pinned reads are
  exact. ``set_state_pruning`` makes reads older than the retention window raise ``StateUnavailable``
  (localnet keeps 256 blocks); block hashes and timestamps survive pruning as on a real node.
* **Subnets.** Netuids 0 (root) and 1 exist at genesis, so the first ``ensure_subnet`` returns 2 as on
  localnet. Registration costs 1000 TAO (the localnet lock cost), the owner hotkey becomes uid 0, and the
  subnet starts with localnet's fast-blocks defaults (tempo 10, weights rate limit 100, commit-reveal on).
* **Weights.** ``set_weights`` quantises like the SDK (max-upscale to u16), enforces registration, the
  rate limit, the validator permit (non-self weights) and the version key. With commit-reveal on, weights
  take effect at the epoch ``commit_reveal_period`` epochs after the commit (a row naming a missing uid is
  dropped at the reveal instead of refused at the commit); ``last_update`` moves at commit time either way.
  Each epoch recomputes validator permits (top ``max_allowed_validators`` by stake, stake > 0) and runs a
  simplified stake-weighted Yuma: self-weights and weights on uids registered after the validator's last
  update are masked, consensus is the stake-weighted median (κ = 1/2), weights are clipped to consensus,
  incentive is the normalised clipped rank, miners earn the miner pool × incentive, validators earn an
  equal validator pool split by stake × clipped row sum, and emission is staked to the hotkey at the alpha
  price (so miners that earn get validator permits later, as on localnet).
* **Commitments.** Hotkey must be registered on the netuid (else ``HotKeyNotRegisteredInSubNet``);
  payloads are ASCII up to 128 bytes; each write uses ``max(len, 100)`` bytes of a ``MaxSpace`` (3100)
  budget that resets every epoch, else ``SpaceLimitExceeded``. The latest value is kept per hotkey, plus
  the full history (one entry per block, the last write of a block wins, exactly what chain state shows).
* **Buybacks.** ``stake_burn`` (a limit below the price fails with ``PriceLimitExceeded``) and
  ``mint_gamma`` record :class:`BuybackEvent` s; ``spend_gamma`` (control) moves minted gamma to a
  published service (``set_service``) and grows ``gamma_spent``. ``shielded`` is accepted and ignored.

Signers are only addresses: the fake reads ``coldkey_ss58`` / ``hotkey_ss58`` from the :class:`KeyBundle`
and **never verifies signatures**. The faucet (``fund``) is unlimited.
"""

from __future__ import annotations

import asyncio
import bisect
import contextlib
import dataclasses
import hashlib
import logging
import math
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Generic, Protocol, TypeVar, runtime_checkable

from ..crypto.canonical import dumps
from ..protocol.common import RAO_PER_TAO
from . import (
    AdminError,
    SubnetNotFound,
    axon_endpoint,
    check_commitment_data,
    check_service_url,
    check_weights,
)
from .adapter import (
    BuybackEvent,
    ChainUnavailable,
    CommitmentView,
    EmissionSnapshot,
    MetagraphView,
    NeuronView,
    StateUnavailable,
    TxResult,
)
from .keys import KeyBundle

logger = logging.getLogger(__name__)

FAKE_NETWORK = "mock"
GENESIS_TIME_MS = 1_767_225_600_000  # 2026-01-01T00:00:00Z, origin of the synthetic clock
ALICE_SS58 = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"  # owner of root on localnet
SUBNET_1_OWNER_SS58 = "5C4hrfjw9DjXZTzV3MwzrrAr9P1MJhSrvWGWqi1eSuyUpnhM"  # owner of netuid 1 on localnet

NETWORK_REGISTRATION_COST_RAO = 1_000 * RAO_PER_TAO
DEFAULT_BURN_RAO = RAO_PER_TAO // 2
MIN_STAKE_RAO = 2_000_000  # 0.002 TAO
DEFAULT_TEMPO = 10
DEFAULT_WEIGHTS_RATE_LIMIT = 100
DEFAULT_SERVING_RATE_LIMIT = 50
DEFAULT_MAX_VALIDATORS = 64
DEFAULT_MAX_UIDS = 256
DEFAULT_COMMIT_REVEAL_PERIOD = 1
DEFAULT_MAX_SPACE = 3_100
MIN_COMMITMENT_SPACE = 100
DEFAULT_ALPHA_PRICE_RAO = RAO_PER_TAO
DEFAULT_MINER_ALPHA_RAO_PER_BLOCK = 410_000_000  # 1 alpha per block x the default 41% miner slot
DEFAULT_FINALITY_LAG = 2
GAMMA_UNITS_PER_USD = 10**9
U16_MAX = 65_535
CONSENSUS_KAPPA = Fraction(1, 2)

T = TypeVar("T")


class DispatchError(Exception):
    """A transaction failed on chain; ``name`` is the pallet error name reported in ``TxResult.message``."""

    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.name = name


@runtime_checkable
class FakeChainControl(Protocol):
    """Test and demo controls of a fake chain (in-process or remote)."""

    async def mine(self, n: int = 1) -> int:
        """Seal ``n`` blocks now and return the new head."""
        ...

    async def set_block_time(self, seconds: float) -> None:
        """Change the block time (auto-mining interval and synthetic clock step)."""
        ...

    async def set_unavailable(self, unavailable: bool) -> None:
        """Make every adapter call raise ``ChainUnavailable`` (the chain keeps producing blocks)."""
        ...

    async def set_tao_usd(self, uusd_per_tao: int | None) -> None:
        """Set (or clear) the TAO/USD oracle price, in micro-USD per TAO."""
        ...

    async def set_alpha_price(self, netuid: int, price_rao: int, moving_price_rao: int | None = None) -> None:
        """Set the spot alpha price (and the EMA price, default: the same) in rao of TAO per alpha."""
        ...

    async def set_miner_emission(self, netuid: int, alpha_rao_per_tempo: int) -> None:
        """Set the alpha paid to miners each epoch."""
        ...

    async def spend_gamma(self, netuid: int, service_hotkey: str, hotkey: str, units: int) -> TxResult:
        """A renter's ``spend_gamma`` of ``units`` from its deposit at ``hotkey`` to ``service_hotkey``."""
        ...

    async def set_state_pruning(self, keep_blocks: int | None) -> None:
        """Keep state for the last ``keep_blocks`` blocks only (None: archive node)."""
        ...

    async def set_finality_lag(self, blocks: int) -> None:
        """How many blocks finality trails the head."""
        ...

    async def service_url(self, netuid: int, hotkey: str) -> str | None:
        """The service URL ``hotkey`` published with ``set_service`` (None if none)."""
        ...


class _History(Generic[T]):
    """Values keyed by the block that wrote them; ``at(b)`` is the value as of the end of block ``b``."""

    def __init__(self) -> None:
        self._blocks: list[int] = []
        self._values: list[T] = []

    def set(self, block: int, value: T) -> None:
        if self._blocks and self._blocks[-1] == block:
            self._values[-1] = value
            return
        if self._blocks and block < self._blocks[-1]:
            raise ValueError("history must be written in block order")
        self._blocks.append(block)
        self._values.append(value)

    def at(self, block: int) -> T | None:
        entry = self.entry_at(block)
        return None if entry is None else entry[1]

    def entry_at(self, block: int) -> tuple[int, T] | None:
        i = bisect.bisect_right(self._blocks, block) - 1
        return (self._blocks[i], self._values[i]) if i >= 0 else None

    def latest(self) -> T | None:
        return self._values[-1] if self._values else None

    def between(self, start: int, end: int) -> list[tuple[int, T]]:
        lo = bisect.bisect_left(self._blocks, start)
        hi = bisect.bisect_right(self._blocks, end)
        return list(zip(self._blocks[lo:hi], self._values[lo:hi], strict=True))


@dataclass
class _Neuron:
    uid: int
    hotkey: str
    coldkey: str
    registered_at: int
    stake_rao: int = 0
    permit: bool = False
    incentive: float = 0.0
    emission_alpha_rao: int = 0
    last_update: int = 0
    axon: str | None = None
    last_serve_block: int | None = None
    weights: dict[int, int] = field(default_factory=dict)  # uid -> u16


@dataclass
class _Commit:
    weights: dict[int, int]
    reveal_epoch: int


@dataclass
class _Subnet:
    netuid: int
    owner_coldkey: str
    owner_hotkey: str
    registered_at: int
    started: bool = False
    tempo: int = DEFAULT_TEMPO
    last_epoch_block: int = 0
    epoch_index: int = 0
    weights_set_rate_limit: int = DEFAULT_WEIGHTS_RATE_LIMIT
    commit_reveal_enabled: bool = True
    commit_reveal_period: int = DEFAULT_COMMIT_REVEAL_PERIOD
    serving_rate_limit: int = DEFAULT_SERVING_RATE_LIMIT
    max_validators: int = DEFAULT_MAX_VALIDATORS
    max_uids: int = DEFAULT_MAX_UIDS
    weights_version_key: int = 0
    gamma_enabled: bool = False
    burn_rao: int = DEFAULT_BURN_RAO
    alpha_price_rao: int = DEFAULT_ALPHA_PRICE_RAO
    moving_price_rao: int = DEFAULT_ALPHA_PRICE_RAO
    miner_alpha_rao_per_tempo: int | None = None
    neurons: list[_Neuron] = field(default_factory=list)
    pending_commits: dict[int, _Commit] = field(default_factory=dict)
    services: dict[str, str] = field(default_factory=dict)

    def miner_emission_per_tempo(self) -> int:
        if self.miner_alpha_rao_per_tempo is not None:
            return self.miner_alpha_rao_per_tempo
        return DEFAULT_MINER_ALPHA_RAO_PER_BLOCK * self.tempo

    def neuron_by_hotkey(self, hotkey: str) -> _Neuron | None:
        for neuron in self.neurons:
            if neuron.hotkey == hotkey:
                return neuron
        return None


@dataclass(frozen=True)
class _Extrinsic:
    index: int
    call: str
    signer: str
    args_hash: str
    success: bool


@dataclass(frozen=True)
class _Block:
    number: int
    hash: str
    timestamp_ms: int
    extrinsics: tuple[_Extrinsic, ...]


@dataclass(frozen=True)
class _SubnetSnapshot:
    view: MetagraphView
    emission: EmissionSnapshot


@dataclass
class _SpaceUsage:
    epoch_index: int
    used: int


def _sha256_hex(*parts: bytes) -> str:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part)
    return digest.hexdigest()


def genesis_hash_for(seed: str) -> str:
    """Genesis hash of a fake chain built with ``seed`` (never equal to a public chain's)."""
    return _sha256_hex(b"spare/fakechain/genesis/v1", seed.encode())


def quantize_weights(weights: Mapping[int, float]) -> dict[int, int]:
    """SDK-style u16 quantisation of a vector that passed ``check_weights``: scale so the largest weight
    is 65535, round, drop zeros."""
    values = {int(uid): float(w) for uid, w in weights.items()}
    top = max(values.values())
    quantized = {uid: round(w / top * U16_MAX) for uid, w in values.items()}
    return {uid: q for uid, q in sorted(quantized.items()) if q > 0}


@dataclass(frozen=True)
class EpochResult:
    """Outcome of :func:`yuma_epoch` for one subnet."""

    incentive: dict[int, Fraction]
    dividends: dict[int, Fraction]


def yuma_epoch(
    stakes: Mapping[int, int],
    weights: Mapping[int, Mapping[int, int]],
    permits: Mapping[int, bool],
    registered_at: Mapping[int, int],
    last_update: Mapping[int, int],
) -> EpochResult:
    """Simplified stake-weighted Yuma consensus, exact (``Fraction``) and order independent.

    Rows come from permitted validators with stake. Self-weights and weights on uids registered after the
    validator's last update are masked, rows are normalised, consensus per column is the stake-weighted
    median (the largest value backed by at least κ = 1/2 of the active stake), weights are clipped to
    consensus, ``incentive`` is the normalised clipped rank and ``dividends`` the normalised
    stake × clipped row sum. Both are empty when no validator has a usable row.
    """
    rows: dict[int, dict[int, Fraction]] = {}
    for validator, row in weights.items():
        if not permits.get(validator) or stakes.get(validator, 0) <= 0:
            continue
        updated = last_update.get(validator, 0)
        kept = {
            uid: w
            for uid, w in row.items()
            if w > 0 and uid != validator and uid in registered_at and registered_at[uid] <= updated
        }
        total = sum(kept.values())
        if total > 0:
            rows[validator] = {uid: Fraction(w, total) for uid, w in kept.items()}
    if not rows:
        return EpochResult(incentive={}, dividends={})

    active_stake = sum(stakes[v] for v in rows)
    columns = sorted({uid for row in rows.values() for uid in row})
    consensus: dict[int, Fraction] = {}
    for uid in columns:
        support = sorted(((row.get(uid, Fraction(0)), stakes[v]) for v, row in rows.items()), reverse=True)
        backed = 0
        consensus[uid] = Fraction(0)
        for value, stake in support:
            backed += stake
            if backed >= CONSENSUS_KAPPA * active_stake:
                consensus[uid] = value
                break

    clipped = {v: {uid: min(w, consensus[uid]) for uid, w in row.items()} for v, row in rows.items()}
    rank = {uid: sum((stakes[v] * clipped[v].get(uid, Fraction(0)) for v in clipped), Fraction(0)) for uid in columns}
    rank_total = sum(rank.values(), Fraction(0))
    incentive = {uid: r / rank_total for uid, r in rank.items() if r > 0} if rank_total > 0 else {}
    bond = {v: stakes[v] * sum(row.values(), Fraction(0)) for v, row in clipped.items()}
    bond_total = sum(bond.values(), Fraction(0))
    dividends = {v: b / bond_total for v, b in bond.items() if b > 0} if bond_total > 0 else {}
    return EpochResult(incentive=incentive, dividends=dividends)


class FakeChain:
    """In-memory chain. See the module docstring for the semantics it mirrors."""

    network: str = FAKE_NETWORK
    stake_burn_nonces: int = 1  # the fake never MEV-shields

    def __init__(
        self,
        *,
        seed: str = "spare-fakechain",
        block_time_s: float = 0.25,
        auto_mine: bool = False,
        clock: Callable[[], int] | None = None,
        finality_lag: int = DEFAULT_FINALITY_LAG,
    ) -> None:
        if block_time_s <= 0:
            raise ValueError("block_time_s must be positive")
        self._block_time_s = block_time_s
        self._auto_mine = auto_mine
        self._clock = clock
        self._finality_lag = finality_lag
        self._genesis_hash = genesis_hash_for(seed)
        self._unavailable = False
        self._keep_blocks: int | None = None

        genesis_ts = clock() if clock is not None else GENESIS_TIME_MS
        self._blocks: list[_Block] = [_Block(0, self._genesis_hash, genesis_ts, ())]
        self._pending: list[_Extrinsic] = []
        self._waiters: list[asyncio.Future[None]] = []
        self._block_event = asyncio.Event()
        self._miner_task: asyncio.Task[None] | None = None

        self._balances: dict[str, int] = {}
        self._hotkey_owner: dict[str, str] = {}
        self._subnets: dict[int, _Subnet] = {
            0: _Subnet(netuid=0, owner_coldkey=ALICE_SS58, owner_hotkey=ALICE_SS58, registered_at=0, tempo=0),
            1: _Subnet(netuid=1, owner_coldkey=SUBNET_1_OWNER_SS58, owner_hotkey=SUBNET_1_OWNER_SS58, registered_at=0),
        }
        self._dirty: set[int] = set(self._subnets)
        self._snapshots: dict[int, _History[_SubnetSnapshot]] = {}
        self._max_space = DEFAULT_MAX_SPACE
        self._space: dict[tuple[int, str], _SpaceUsage] = {}
        self._commitments: dict[tuple[int, str], _History[str]] = {}
        self._buybacks: list[tuple[int, BuybackEvent]] = []  # (netuid, event)
        self._gamma_network_enabled = False
        self._tao_usd: _History[int | None] = _History()
        self._tao_usd.set(0, None)
        self._gamma_deposits: dict[tuple[int, str], int] = {}
        self._gamma_spent: dict[tuple[int, str, str], _History[int]] = {}
        self._nonces: dict[str, int] = {}  # included extrinsics per signer
        self._snapshot(0)

    # ------------------------------------------------------------------ lifecycle

    async def connect(self) -> None:
        """Start auto-mining if this chain was built with ``auto_mine=True``."""
        if self._auto_mine and self._miner_task is None:
            self._miner_task = asyncio.create_task(self._mine_forever(), name="fakechain-miner")
            logger.info("fake chain auto-mining every %.3f s", self._block_time_s)

    async def close(self) -> None:
        """Stop auto-mining; transactions still waiting for a block fail with ``ChainUnavailable``."""
        if self._miner_task is not None:
            self._miner_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._miner_task
            self._miner_task = None
        for waiter in self._waiters:
            if not waiter.done():
                waiter.set_exception(ChainUnavailable("fake chain closed before inclusion"))
        self._waiters.clear()

    async def _mine_forever(self) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._block_time_s
        while True:
            await asyncio.sleep(max(0.0, deadline - loop.time()))
            self._seal()
            deadline = max(deadline + self._block_time_s, loop.time())

    # ------------------------------------------------------------------ block production

    @property
    def _head(self) -> int:
        return self._blocks[-1].number

    def _next_timestamp(self) -> int:
        previous = self._blocks[-1].timestamp_ms
        if self._clock is None:
            return previous + max(1, round(self._block_time_s * 1000))
        return max(previous + 1, self._clock())

    def _seal(self) -> None:
        number = self._head + 1
        parent = self._blocks[-1].hash
        timestamp = self._next_timestamp()
        extrinsics = tuple(self._pending)
        body = dumps([[x.index, x.call, x.signer, x.args_hash, x.success] for x in extrinsics])
        block_hash = _sha256_hex(
            b"spare/fakechain/block/v1",
            bytes.fromhex(parent),
            number.to_bytes(8, "big"),
            timestamp.to_bytes(8, "big"),
            hashlib.sha256(body).digest(),
        )
        self._blocks.append(_Block(number, block_hash, timestamp, extrinsics))
        for extrinsic in extrinsics:
            self._nonces[extrinsic.signer] = self._nonces.get(extrinsic.signer, 0) + 1
        self._pending = []
        self._snapshot(number)
        waiters, self._waiters = self._waiters, []
        for waiter in waiters:
            if not waiter.done():
                waiter.set_result(None)
        event, self._block_event = self._block_event, asyncio.Event()
        event.set()
        self._on_initialize(number + 1)

    def _on_initialize(self, block: int) -> None:
        """Start of block ``block``: run the epochs that are due (they write state keyed by ``block``)."""
        for subnet in self._subnets.values():
            if subnet.started and subnet.tempo > 0 and block - subnet.last_epoch_block >= subnet.tempo:
                self._run_epoch(subnet, block)

    def _snapshot(self, block: int) -> None:
        for netuid in sorted(self._dirty):
            subnet = self._subnets[netuid]
            self._snapshots.setdefault(netuid, _History()).set(block, self._subnet_snapshot(subnet, block))
        self._dirty.clear()

    @staticmethod
    def _subnet_snapshot(subnet: _Subnet, block: int) -> _SubnetSnapshot:
        neurons = tuple(
            NeuronView(
                uid=n.uid,
                hotkey=n.hotkey,
                coldkey=n.coldkey,
                validator_permit=n.permit,
                stake_rao=n.stake_rao,
                incentive=n.incentive,
                emission_alpha_rao=n.emission_alpha_rao,
                last_update=n.last_update,
                axon=n.axon,
            )
            for n in subnet.neurons
        )
        view = MetagraphView(
            netuid=subnet.netuid,
            block=block,
            owner_hotkey=subnet.owner_hotkey,
            owner_coldkey=subnet.owner_coldkey,
            tempo=subnet.tempo,
            alpha_price_rao=subnet.alpha_price_rao,
            neurons=neurons,
        )
        emission = EmissionSnapshot(
            block=block,
            tempo=subnet.tempo,
            miner_alpha_rao_per_tempo=subnet.miner_emission_per_tempo(),
            moving_price_rao=subnet.moving_price_rao,
        )
        return _SubnetSnapshot(view=view, emission=emission)

    def _run_epoch(self, subnet: _Subnet, block: int) -> None:
        subnet.last_epoch_block = block
        subnet.epoch_index += 1
        self._dirty.add(subnet.netuid)
        for uid, commit in sorted(subnet.pending_commits.items()):
            # A revealed row naming a missing uid fails on chain and is dropped, like the timelocked reveal.
            if commit.reveal_epoch <= subnet.epoch_index and _uids_exist(subnet, commit.weights):
                subnet.neurons[uid].weights = dict(commit.weights)
        subnet.pending_commits = {
            uid: c for uid, c in subnet.pending_commits.items() if c.reveal_epoch > subnet.epoch_index
        }
        ranked = sorted((n for n in subnet.neurons if n.stake_rao > 0), key=lambda n: (-n.stake_rao, n.uid))
        permitted = {n.uid for n in ranked[: subnet.max_validators]}
        for neuron in subnet.neurons:
            neuron.permit = neuron.uid in permitted

        result = yuma_epoch(
            stakes={n.uid: n.stake_rao for n in subnet.neurons},
            weights={n.uid: n.weights for n in subnet.neurons if n.weights},
            permits={n.uid: n.permit for n in subnet.neurons},
            registered_at={n.uid: n.registered_at for n in subnet.neurons},
            last_update={n.uid: n.last_update for n in subnet.neurons},
        )
        pool = subnet.miner_emission_per_tempo()
        for neuron in subnet.neurons:
            share = result.incentive.get(neuron.uid, Fraction(0))
            dividend = result.dividends.get(neuron.uid, Fraction(0))
            neuron.incentive = float(share)
            neuron.emission_alpha_rao = math.floor(pool * share) + math.floor(pool * dividend)
            neuron.stake_rao += neuron.emission_alpha_rao * subnet.alpha_price_rao // RAO_PER_TAO
        logger.debug("epoch %d on netuid %d at block %d", subnet.epoch_index, subnet.netuid, block)

    async def _include(
        self,
        call: str,
        signer: str,
        apply: Callable[[int, int], dict | None],
        *,
        args: Mapping[str, object],
        node_check: bool = True,
    ) -> TxResult:
        """Apply one extrinsic to the pending block, then wait until that block is sealed.

        ``apply(block, index)`` validates first and mutates only on success (a ``DispatchError`` leaves the
        state untouched, as a failed extrinsic does). ``node_check=False`` lets test controls through while
        the chain is unavailable.
        """
        if node_check:
            self._ensure_available()
        block = self._head + 1
        index = len(self._pending) + 1
        try:
            data = apply(block, index) or {}
        except DispatchError as exc:
            result = TxResult(success=False, block=block, extrinsic_index=index, message=exc.name)
        else:
            result = TxResult(success=True, block=block, extrinsic_index=index, message="Success", data=data)
        self._pending.append(_Extrinsic(index, call, signer, _sha256_hex(dumps(args)), result.success))
        if self._miner_task is None:
            self._seal()
        else:
            waiter: asyncio.Future[None] = asyncio.get_running_loop().create_future()
            self._waiters.append(waiter)
            await waiter
        return result

    # ------------------------------------------------------------------ guards

    def _ensure_available(self) -> None:
        if self._unavailable:
            raise ChainUnavailable("fake chain is unavailable")

    def _check_block(self, block: int) -> None:
        if block < 0 or block > self._head:
            raise ChainUnavailable(f"block {block} has not been produced (head {self._head})")

    def _check_state(self, block: int | None) -> int:
        self._ensure_available()
        if block is None:
            return self._head
        self._check_block(block)
        if self._keep_blocks is not None and block < self._head - self._keep_blocks:
            raise StateUnavailable(f"state of block {block} was pruned (keeping {self._keep_blocks} blocks)")
        return block

    def _range_ok(self, from_block: int, to_block: int) -> bool:
        """Check a block range read (needs the state of both ends); False for an empty range."""
        self._ensure_available()
        if to_block < max(0, from_block):
            return False
        self._check_state(to_block)
        self._check_state(max(0, from_block))
        return True

    def _subnet(self, netuid: int) -> _Subnet:
        subnet = self._subnets.get(netuid)
        if subnet is None:
            raise DispatchError("SubnetNotExists")
        return subnet

    def _snapshot_at(self, netuid: int, block: int) -> _SubnetSnapshot:
        history = self._snapshots.get(netuid)
        snapshot = history.at(block) if history is not None else None
        if snapshot is None:
            raise SubnetNotFound(f"subnet {netuid} does not exist at block {block}")
        return snapshot

    def _debit(self, coldkey: str, amount: int) -> None:
        if self._balances.get(coldkey, 0) < amount:
            raise DispatchError("NotEnoughBalanceToStake")
        self._balances[coldkey] -= amount

    # ------------------------------------------------------------------ ChainAdapter: blocks

    async def genesis_hash(self) -> str:
        self._ensure_available()
        return self._genesis_hash

    async def current_block(self) -> int:
        self._ensure_available()
        return self._head

    async def finalized_block(self) -> int:
        self._ensure_available()
        return max(0, self._head - self._finality_lag)

    async def block_hash(self, block: int) -> str:
        self._ensure_available()
        self._check_block(block)
        return self._blocks[block].hash

    async def block_timestamp_ms(self, block: int) -> int:
        self._ensure_available()
        self._check_block(block)
        return self._blocks[block].timestamp_ms

    async def wait_for_block(self, block: int, timeout_s: float) -> int:
        """Return once the head is >= ``block``. Raises ``TimeoutError`` (nothing mines without auto-mining
        unless ``mine`` is called) and ``ChainUnavailable`` while the chain is unavailable."""

        async def reach() -> int:
            while True:
                self._ensure_available()
                if self._head >= block:
                    return self._head
                await self._block_event.wait()

        try:
            return await asyncio.wait_for(reach(), timeout_s)
        except TimeoutError as exc:
            raise TimeoutError(f"block {block} not reached within {timeout_s} s (head {self._head})") from exc

    async def block_time_s(self) -> float:
        self._ensure_available()
        return self._block_time_s

    # ------------------------------------------------------------------ ChainAdapter: reads

    async def metagraph(self, netuid: int, block: int | None = None) -> MetagraphView:
        at = self._check_state(block)
        return dataclasses.replace(self._snapshot_at(netuid, at).view, block=at)

    async def get_commitment(self, netuid: int, hotkey: str, block: int | None = None) -> CommitmentView | None:
        at = self._check_state(block)
        history = self._commitments.get((netuid, hotkey))
        if history is None:
            return None
        entry = history.entry_at(at)
        if entry is None:
            return None
        written, data = entry
        return CommitmentView(hotkey=hotkey, block=written, data=data)

    async def commitment_history(
        self, netuid: int, hotkey: str, from_block: int, to_block: int
    ) -> list[CommitmentView]:
        if not self._range_ok(from_block, to_block):
            return []
        history = self._commitments.get((netuid, hotkey))
        if history is None:
            return []
        return [CommitmentView(hotkey=hotkey, block=b, data=d) for b, d in history.between(from_block, to_block)]

    async def buyback_events(self, netuid: int, from_block: int, to_block: int) -> list[BuybackEvent]:
        if not self._range_ok(from_block, to_block):
            return []
        return [
            event
            for event_netuid, event in self._buybacks
            if event_netuid == netuid and from_block <= event.block <= to_block
        ]

    async def emission_snapshot(self, netuid: int, block: int) -> EmissionSnapshot:
        at = self._check_state(block)
        return dataclasses.replace(self._snapshot_at(netuid, at).emission, block=at)

    async def tao_usd_uusd(self, block: int | None = None) -> int | None:
        at = self._check_state(block)
        return self._tao_usd.at(at)

    async def gamma_spent(self, netuid: int, service_hotkey: str, hotkey: str, block: int) -> int:
        at = self._check_state(block)
        history = self._gamma_spent.get((netuid, service_hotkey, hotkey))
        value = history.at(at) if history is not None else None
        return value or 0

    async def gamma_spends(self, netuid: int, service_hotkey: str, block: int) -> dict[str, int]:
        at = self._check_state(block)
        spends = {key[2]: history.at(at) or 0 for key, history in self._gamma_spent.items()
                  if key[:2] == (netuid, service_hotkey)}
        return {hotkey: units for hotkey, units in sorted(spends.items()) if units}

    async def account_nonce(self, ss58: str) -> int:
        self._ensure_available()
        return self._nonces.get(ss58, 0)

    # ------------------------------------------------------------------ ChainAdapter: transactions

    async def set_weights(
        self, netuid: int, weights: dict[int, float], signer: KeyBundle, version_key: int = 0
    ) -> TxResult:
        check_weights(weights)
        quantized = quantize_weights(weights)
        hotkey = signer.hotkey_ss58

        def apply(block: int, index: int) -> dict:
            subnet = self._subnet(netuid)
            neuron = subnet.neuron_by_hotkey(hotkey)
            if neuron is None:
                raise DispatchError("HotKeyNotRegisteredInSubNet")
            if not subnet.commit_reveal_enabled and not _uids_exist(subnet, quantized):
                raise DispatchError("UidVecContainInvalidOne")
            if version_key < subnet.weights_version_key:
                raise DispatchError("IncorrectWeightVersionKey")
            if (
                subnet.weights_set_rate_limit
                and neuron.last_update > 0
                and block - neuron.last_update < subnet.weights_set_rate_limit
            ):
                raise DispatchError("SettingWeightsTooFast")
            if set(quantized) != {neuron.uid} and not neuron.permit:
                raise DispatchError("NeuronNoValidatorPermit")
            neuron.last_update = block
            self._dirty.add(netuid)
            if subnet.commit_reveal_enabled:
                reveal = subnet.epoch_index + subnet.commit_reveal_period
                subnet.pending_commits[neuron.uid] = _Commit(weights=quantized, reveal_epoch=reveal)
                return {"commit_reveal": True, "reveal_epoch": reveal}
            neuron.weights = quantized
            return {"commit_reveal": False}

        return await self._include(
            "SubtensorModule.set_mechanism_weights",
            hotkey,
            apply,
            args={"netuid": netuid, "weights": {str(u): w for u, w in quantized.items()}, "version_key": version_key},
        )

    async def commit(self, netuid: int, data: str, signer: KeyBundle) -> TxResult:
        raw = check_commitment_data(data)
        hotkey = signer.hotkey_ss58

        def apply(block: int, index: int) -> None:
            subnet = self._subnets.get(netuid)
            if subnet is None or subnet.neuron_by_hotkey(hotkey) is None:
                raise DispatchError("HotKeyNotRegisteredInSubNet")
            usage = self._space.get((netuid, hotkey))
            if usage is None or usage.epoch_index != subnet.epoch_index:
                usage = _SpaceUsage(epoch_index=subnet.epoch_index, used=0)
            required = max(len(raw), MIN_COMMITMENT_SPACE)
            if usage.used + required > self._max_space:
                raise DispatchError("SpaceLimitExceeded")
            usage.used += required
            self._space[(netuid, hotkey)] = usage
            self._commitments.setdefault((netuid, hotkey), _History()).set(block, data)

        return await self._include("Commitments.set_commitment", hotkey, apply, args={"netuid": netuid, "data": data})

    async def stake_burn(
        self,
        netuid: int,
        amount_rao: int,
        signer: KeyBundle,
        *,
        hotkey_ss58: str,
        limit_price_rao: int | None = None,
        shielded: bool = True,
    ) -> TxResult:
        coldkey = signer.coldkey_ss58

        def apply(block: int, index: int) -> dict:
            if netuid == 0:
                raise DispatchError("CannotBurnOrRecycleOnRootSubnet")
            subnet = self._subnet(netuid)
            if not subnet.started:
                raise DispatchError("SubtokenDisabled")
            if hotkey_ss58 not in self._hotkey_owner:
                raise DispatchError("HotKeyAccountNotExists")
            if amount_rao < MIN_STAKE_RAO:
                raise DispatchError("AmountTooLow")
            if limit_price_rao is not None and subnet.alpha_price_rao > limit_price_rao:
                raise DispatchError("PriceLimitExceeded")
            self._debit(coldkey, amount_rao)
            event = BuybackEvent("stake_burn", block, index, coldkey, hotkey_ss58, amount_rao)
            self._buybacks.append((netuid, event))
            return {"alpha_burned_rao": amount_rao * RAO_PER_TAO // subnet.alpha_price_rao}

        return await self._include(
            "SubtensorModule.add_stake_burn",
            coldkey,
            apply,
            args={"netuid": netuid, "hotkey": hotkey_ss58, "amount": amount_rao, "limit": limit_price_rao},
        )

    async def serve_endpoint(self, netuid: int, ip: str, port: int, signer: KeyBundle) -> TxResult:
        endpoint = axon_endpoint(ip, port)
        hotkey = signer.hotkey_ss58

        def apply(block: int, index: int) -> None:
            subnet = self._subnet(netuid)
            neuron = subnet.neuron_by_hotkey(hotkey)
            if neuron is None:
                raise DispatchError("HotKeyNotRegisteredInNetwork")
            if (
                neuron.last_serve_block is not None
                and subnet.serving_rate_limit
                and block - neuron.last_serve_block < subnet.serving_rate_limit
            ):
                raise DispatchError("ServingRateLimitExceeded")
            neuron.axon = endpoint
            neuron.last_serve_block = block
            self._dirty.add(netuid)

        return await self._include(
            "SubtensorModule.serve_axon", hotkey, apply, args={"netuid": netuid, "endpoint": endpoint}
        )

    async def set_service(self, netuid: int, url: str, signer: KeyBundle) -> TxResult:
        if url:
            check_service_url(url)
        coldkey = signer.coldkey_ss58
        hotkey = signer.hotkey_ss58

        def apply(block: int, index: int) -> None:
            subnet = self._subnet(netuid)
            neuron = subnet.neuron_by_hotkey(hotkey)
            is_owner = hotkey == subnet.owner_hotkey and coldkey == subnet.owner_coldkey
            if not is_owner and (neuron is None or not neuron.permit):
                raise DispatchError("NeuronNoValidatorPermit")
            if url:
                subnet.services[hotkey] = url
            else:
                subnet.services.pop(hotkey, None)

        return await self._include(
            "SubtensorModule.set_service", coldkey, apply, args={"netuid": netuid, "hotkey": hotkey, "url": url}
        )

    # ------------------------------------------------------------------ ChainAdmin

    async def ensure_subnet(self, owner: KeyBundle) -> int:
        coldkey, hotkey = owner.coldkey_ss58, owner.hotkey_ss58
        self._ensure_available()
        for subnet in self._subnets.values():
            if subnet.netuid != 0 and subnet.owner_coldkey == coldkey and subnet.owner_hotkey == hotkey:
                return subnet.netuid

        def apply(block: int, index: int) -> dict:
            owner_of = self._hotkey_owner.get(hotkey)
            if owner_of is not None and owner_of != coldkey:
                raise DispatchError("NonAssociatedColdKey")
            self._debit(coldkey, NETWORK_REGISTRATION_COST_RAO)
            netuid = max(self._subnets) + 1
            subnet = _Subnet(
                netuid=netuid,
                owner_coldkey=coldkey,
                owner_hotkey=hotkey,
                registered_at=block,
                started=True,
                last_epoch_block=block,
            )
            subnet.neurons.append(_Neuron(uid=0, hotkey=hotkey, coldkey=coldkey, registered_at=block))
            self._subnets[netuid] = subnet
            self._hotkey_owner[hotkey] = coldkey
            self._dirty.add(netuid)
            return {"netuid": netuid}

        result = await self._include("SubtensorModule.register_network", coldkey, apply, args={"hotkey": hotkey})
        netuid = int(_admin_ok(result, "register_network")["netuid"])
        logger.info("fake chain registered subnet %d", netuid)
        return netuid

    async def register(self, netuid: int, who: KeyBundle) -> int:
        coldkey, hotkey = who.coldkey_ss58, who.hotkey_ss58
        self._ensure_available()
        existing = self._subnets.get(netuid)
        if existing is not None and (neuron := existing.neuron_by_hotkey(hotkey)) is not None:
            return neuron.uid

        def apply(block: int, index: int) -> dict:
            subnet = self._subnet(netuid)
            if netuid == 0:
                raise DispatchError("RegistrationNotPermittedOnRootSubnet")
            owner_of = self._hotkey_owner.get(hotkey)
            if owner_of is not None and owner_of != coldkey:
                raise DispatchError("NonAssociatedColdKey")
            if len(subnet.neurons) >= subnet.max_uids:
                raise DispatchError("TooManyUids")
            self._debit(coldkey, subnet.burn_rao)
            uid = len(subnet.neurons)
            subnet.neurons.append(_Neuron(uid=uid, hotkey=hotkey, coldkey=coldkey, registered_at=block))
            self._hotkey_owner[hotkey] = coldkey
            self._dirty.add(netuid)
            return {"uid": uid}

        result = await self._include(
            "SubtensorModule.burned_register", coldkey, apply, args={"netuid": netuid, "hotkey": hotkey}
        )
        return int(_admin_ok(result, "burned_register")["uid"])

    async def fund(self, ss58: str, amount_rao: int) -> None:
        if amount_rao <= 0:
            raise ValueError("amount_rao must be positive")

        def apply(block: int, index: int) -> None:
            self._balances[ss58] = self._balances.get(ss58, 0) + amount_rao

        _admin_ok(
            await self._include(
                "Balances.transfer_keep_alive", ALICE_SS58, apply, args={"dest": ss58, "value": amount_rao}
            ),
            "transfer",
        )

    async def add_stake(self, netuid: int, who: KeyBundle, amount_rao: int) -> None:
        coldkey, hotkey = who.coldkey_ss58, who.hotkey_ss58

        def apply(block: int, index: int) -> None:
            subnet = self._subnet(netuid)
            neuron = subnet.neuron_by_hotkey(hotkey)
            if neuron is None:
                raise DispatchError("HotKeyNotRegisteredInSubNet")
            if amount_rao < MIN_STAKE_RAO:
                raise DispatchError("AmountTooLow")
            self._debit(coldkey, amount_rao)
            neuron.stake_rao += amount_rao
            self._dirty.add(netuid)

        _admin_ok(
            await self._include(
                "SubtensorModule.add_stake",
                coldkey,
                apply,
                args={"netuid": netuid, "hotkey": hotkey, "amount": amount_rao},
            ),
            "add_stake",
        )

    async def sudo_set(self, netuid: int, name: str, value: int | bool) -> None:
        setter = _SUDO_SETTERS.get(name)
        if setter is None:
            raise ValueError(f"unknown sudo parameter {name!r}")

        def apply(block: int, index: int) -> None:
            setter(self, netuid, value, block)

        _admin_ok(
            await self._include("Sudo.sudo", ALICE_SS58, apply, args={"netuid": netuid, "name": name, "value": value}),
            f"sudo_set {name}",
        )

    async def mint_gamma(self, netuid: int, who: KeyBundle, amount_rao: int) -> TxResult:
        coldkey, hotkey = who.coldkey_ss58, who.hotkey_ss58

        def apply(block: int, index: int) -> dict:
            subnet = self._subnet(netuid)
            if not (self._gamma_network_enabled and subnet.gamma_enabled):
                raise DispatchError("GammaDisabled")
            if not subnet.started:
                raise DispatchError("SubtokenDisabled")
            price = self._tao_usd.at(block)
            if price is None:
                raise DispatchError("TaoUsdPriceUnavailable")
            units = amount_rao * price * GAMMA_UNITS_PER_USD // (RAO_PER_TAO * 1_000_000)
            if units < GAMMA_UNITS_PER_USD // 10:
                raise DispatchError("AmountTooLow")
            self._debit(coldkey, amount_rao)
            key = (netuid, hotkey)
            self._gamma_deposits[key] = self._gamma_deposits.get(key, 0) + units
            self._buybacks.append((netuid, BuybackEvent("gamma_mint", block, index, coldkey, hotkey, amount_rao)))
            return {"gamma_units": units}

        return await self._include(
            "SubtensorModule.mint_gamma",
            coldkey,
            apply,
            args={"netuid": netuid, "hotkey": hotkey, "amount": amount_rao},
        )

    # ------------------------------------------------------------------ FakeChainControl

    async def mine(self, n: int = 1) -> int:
        if n < 0:
            raise ValueError("n must be >= 0")
        for _ in range(n):
            self._seal()
        return self._head

    async def set_block_time(self, seconds: float) -> None:
        if seconds <= 0:
            raise ValueError("block time must be positive")
        self._block_time_s = seconds

    async def set_unavailable(self, unavailable: bool) -> None:
        self._unavailable = unavailable

    async def set_tao_usd(self, uusd_per_tao: int | None) -> None:
        """Takes effect in the next block, like an oracle feed (sealed at once without auto-mining)."""
        if uusd_per_tao is not None and uusd_per_tao <= 0:
            raise ValueError("price must be positive")

        def apply(block: int, index: int) -> None:
            self._tao_usd.set(block, uusd_per_tao)

        await self._control("Control.set_tao_usd", apply, {"price": uusd_per_tao})

    async def set_alpha_price(self, netuid: int, price_rao: int, moving_price_rao: int | None = None) -> None:
        """Takes effect in the next block."""
        if price_rao <= 0 or (moving_price_rao is not None and moving_price_rao < 0):
            raise ValueError("prices must be positive")
        subnet = self._existing(netuid)

        def apply(block: int, index: int) -> None:
            subnet.alpha_price_rao = price_rao
            subnet.moving_price_rao = price_rao if moving_price_rao is None else moving_price_rao
            self._dirty.add(netuid)

        await self._control(
            "Control.set_alpha_price", apply, {"netuid": netuid, "price": price_rao, "moving": moving_price_rao}
        )

    async def set_miner_emission(self, netuid: int, alpha_rao_per_tempo: int) -> None:
        """Takes effect in the next block."""
        if alpha_rao_per_tempo < 0:
            raise ValueError("emission must be >= 0")
        subnet = self._existing(netuid)

        def apply(block: int, index: int) -> None:
            subnet.miner_alpha_rao_per_tempo = alpha_rao_per_tempo
            self._dirty.add(netuid)

        await self._control("Control.set_miner_emission", apply, {"netuid": netuid, "per_tempo": alpha_rao_per_tempo})

    async def _control(self, call: str, apply: Callable[[int, int], dict | None], args: dict[str, object]) -> None:
        result = await self._include(call, ALICE_SS58, apply, args=args, node_check=False)
        if not result.success:
            raise ValueError(f"{call} failed: {result.message}")

    async def spend_gamma(self, netuid: int, service_hotkey: str, hotkey: str, units: int) -> TxResult:
        def apply(block: int, index: int) -> None:
            subnet = self._subnet(netuid)
            if service_hotkey not in subnet.services:
                raise DispatchError("ServiceDoesNotExist")
            if units <= 0:
                raise DispatchError("AmountTooLow")
            key = (netuid, hotkey)
            balance = self._gamma_deposits.get(key)
            if balance is None:
                raise DispatchError("GammaDepositDoesNotExist")
            if balance < units:
                raise DispatchError("InsufficientGammaBalance")
            self._gamma_deposits[key] = balance - units
            history = self._gamma_spent.setdefault((netuid, service_hotkey, hotkey), _History())
            history.set(block, (history.latest() or 0) + units)

        return await self._include(
            "SubtensorModule.spend_gamma",
            hotkey,
            apply,
            args={"netuid": netuid, "service": service_hotkey, "amount": units},
        )

    async def set_state_pruning(self, keep_blocks: int | None) -> None:
        if keep_blocks is not None and keep_blocks < 0:
            raise ValueError("keep_blocks must be >= 0")
        self._keep_blocks = keep_blocks

    async def set_finality_lag(self, blocks: int) -> None:
        if blocks < 0:
            raise ValueError("finality lag must be >= 0")
        self._finality_lag = blocks

    async def service_url(self, netuid: int, hotkey: str) -> str | None:
        return self._existing(netuid).services.get(hotkey)

    def _existing(self, netuid: int) -> _Subnet:
        subnet = self._subnets.get(netuid)
        if subnet is None:
            raise SubnetNotFound(f"subnet {netuid} does not exist")
        return subnet

    # ------------------------------------------------------------------ sudo setters

    def _set_subnet_field(self, netuid: int, attribute: str, value: int | bool, minimum: int = 0) -> None:
        subnet = self._subnet(netuid)
        number = int(value)
        if number < minimum:
            raise DispatchError("InvalidValue")
        setattr(subnet, attribute, type(getattr(subnet, attribute))(number))
        self._dirty.add(netuid)


def _uids_exist(subnet: _Subnet, weights: Mapping[int, int]) -> bool:
    return all(0 <= uid < len(subnet.neurons) for uid in weights)


def _admin_ok(result: TxResult, operation: str) -> dict:
    if not result.success:
        raise AdminError(f"{operation} failed: {result.message}", result.message)
    return result.data


def _set_tempo(chain: FakeChain, netuid: int, value: int | bool, block: int) -> None:
    chain._set_subnet_field(netuid, "tempo", value, minimum=1)
    chain._subnets[netuid].last_epoch_block = block


def _set_max_space(chain: FakeChain, netuid: int, value: int | bool, block: int) -> None:
    if int(value) < MIN_COMMITMENT_SPACE:
        raise DispatchError("InvalidValue")
    chain._max_space = int(value)


def _set_gamma_enabled(chain: FakeChain, netuid: int, value: int | bool, block: int) -> None:
    """Enabling turns gamma on network-wide and on the subnet; disabling turns off the subnet only."""
    subnet = chain._subnet(netuid)
    chain._gamma_network_enabled = chain._gamma_network_enabled or bool(value)
    subnet.gamma_enabled = bool(value)


def _set_tao_usd(chain: FakeChain, netuid: int, value: int | bool, block: int) -> None:
    if int(value) <= 0:
        raise DispatchError("InvalidValue")
    chain._tao_usd.set(block, int(value))


def _no_op(chain: FakeChain, netuid: int, value: int | bool, block: int) -> None:
    """``admin_freeze_window``: the fake has no freeze window, accept and ignore."""


def _field_setter(attribute: str, minimum: int = 0) -> Callable[[FakeChain, int, int | bool, int], None]:
    def setter(chain: FakeChain, netuid: int, value: int | bool, block: int) -> None:
        chain._set_subnet_field(netuid, attribute, value, minimum)

    return setter


_SUDO_SETTERS: dict[str, Callable[[FakeChain, int, int | bool, int], None]] = {
    "weights_set_rate_limit": _field_setter("weights_set_rate_limit"),
    "commit_reveal_weights_enabled": _field_setter("commit_reveal_enabled"),
    "commit_reveal_period": _field_setter("commit_reveal_period", minimum=1),
    "tempo": _set_tempo,
    "commitments_max_space": _set_max_space,
    "serving_rate_limit": _field_setter("serving_rate_limit"),
    "max_allowed_validators": _field_setter("max_validators", minimum=1),
    "weights_version_key": _field_setter("weights_version_key"),
    "admin_freeze_window": _no_op,
    "gamma_enabled": _set_gamma_enabled,
    "tao_usd_uusd": _set_tao_usd,
}

_shared: dict[str, FakeChain] = {}


def shared_fake_chain(endpoint: str = "memory://", *, block_time_s: float = 0.25) -> FakeChain:
    """The process-wide :class:`FakeChain` for a ``memory://`` endpoint (auto-mining, wall-clock time),
    so every component in one process sees the same chain."""
    chain = _shared.get(endpoint)
    if chain is None:
        chain = FakeChain(seed=endpoint, block_time_s=block_time_s, auto_mine=True, clock=wall_clock_ms)
        _shared[endpoint] = chain
    return chain


def wall_clock_ms() -> int:
    """Unix time in milliseconds (the block timestamp source of an auto-mining fake chain)."""
    return time.time_ns() // 1_000_000
