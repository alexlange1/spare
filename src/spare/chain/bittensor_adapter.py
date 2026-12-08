"""``ChainAdapter`` on a real subtensor (localnet, testnet, finney) through the bittensor 11.3.8 async client.

Mapping of the contract onto the SDK (verified against the installed source and on
``subtensor-localnet:v498``):

* ``metagraph`` — ``client.subnets.metagraph(netuid, block, commitments=False)`` pinned to one block.
  ``stake_rao`` is the neuron's total stake (alpha) valued at the spot price, i.e. TAO-equivalent rao.
* ``set_weights`` — the ``SetWeights`` intent (u16 quantisation, plain or timelocked commit-reveal v4 chosen
  by the SDK; the chain auto-reveals). Client-side preflight failures map to the chain's error names
  (``SettingWeightsTooFast``, ``HotKeyNotRegisteredInSubNet``, ``NeuronNoValidatorPermit``).
* ``commit`` — raw ``Commitments.set_commitment`` signed by the hotkey (no SDK intent exists).
* ``get_commitment`` / ``commitment_history`` — ``Commitments.CommitmentOf`` read at a block. History walks
  backwards: the record at ``to_block`` names its inclusion block ``b``; the record at ``b - 1`` names the
  previous one, and so on until ``from_block``. That is one state read per commitment, exact except that
  two writes in one block show only the last (as chain state does). Pruned state raises
  ``StateUnavailable`` unless an archive serves it (below).
* Archives: every SDK read (``RpcSubstrate._read``, which the raw helpers of :mod:`spare.chain.events` also go
  through) that hits state the node discarded ("State already discarded") is retried on the client's archive pool.
  :meth:`BittensorChain.from_settings` passes ``Settings.chain_archive_endpoints``, else the SDK's default pool for
  the network (Finney's public archives; none for test and local).
* ``stake_burn`` — ``StakeBurn`` (``add_stake_burn``), MEV-shielded unless ``shielded=False`` or the adapter
  turned shielding off. By default the adapter decides on :meth:`BittensorChain.connect`, from the chain itself:
  off only for the ``local`` network on a chain whose genesis is not Finney's or testnet's (a localnet, where the
  SDK's 8-block shield era is anchored at a finalized head that trails by 5-8 fast blocks and the pool rejects the
  carrier), on everywhere else. A shielded burn uses two account nonces (``stake_burn_nonces``), and an SDK error
  that names no error raises ``ChainUnavailable`` (the burn is a spend: its refusal must be proven).
* ``buyback_events`` — ``AddStakeBurn`` and ``GammaMinted`` events per block (see :mod:`spare.chain.events`).
* ``emission_snapshot`` — ``SubnetAlphaOutEmission`` × tempo × the miner slot of the subnet's emission
  weights, plus the EMA price ``SubnetMovingPrice``.
* ``tao_usd_uusd`` — the accepted price of ``TaoUsdPrice`` at the block (the chain's ``tao_usd_price_at``).
* ``gamma_spent`` — raw ``GammaSpent`` units (10^9 per gamma, one gamma per US dollar); ``gamma_spends`` iterates
  ``GammaSpent`` under the ``(netuid, service_hotkey)`` prefix at a block in one ``query_map``.
* ``account_nonce`` — ``System.Account`` nonce at the head (included extrinsics only, not the pool).
* ``block_timestamp_ms`` — the ``Timestamp.set`` inherent of the block body (survives state pruning), else
  ``Timestamp.Now`` at the block.

Errors: transport failures raise ``ChainUnavailable``, pruned state ``StateUnavailable``, a missing subnet
:class:`~spare.chain.SubnetNotFound`, and transactions that fail in the pool or in dispatch return
``TxResult(success=False, message=<error name>)``. A submission whose outcome is unknown (the connection
dropped after sending) raises ``ChainUnavailable``: reconcile with chain reads before resubmitting a spend.
Block hashes are 64 lower-case hex characters without ``0x``.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any, TypeVar

import bittensor as bt
from bittensor._generated import runtime_apis as rt
from bittensor._generated import storage as st
from bittensor._transport.errors import StateDiscardedError
from bittensor.balance import Balance
from bittensor.emission_weights import ONE as EMISSION_ONE
from bittensor.intents.commitments import commitment_info
from bittensor.result import BittensorError, ConnectionNotReady, ErrorCode, ExtrinsicResult, RpcConnectionError
from bittensor.result import ChainError as SdkChainError
from bittensor.settings import default_archive_endpoints
from websockets.exceptions import WebSocketException

from ..protocol.common import RAO_PER_TAO
from . import (
    SubnetNotFound,
    axon_endpoint,
    check_commitment_data,
    check_service_url,
    check_weights,
    normalize_block_hash,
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
from .events import (
    buyback_events_in_block,
    decode_commitment_record,
    extrinsic_signers,
    fetch_block_events,
    fetch_block_extrinsics,
    fetch_block_hash,
    fetch_block_timestamp_ms,
    needs_signers,
    timestamp_ms_from_extrinsics,
)
from .keys import KeyBundle

if TYPE_CHECKING:
    from ..config import Settings

logger = logging.getLogger(__name__)

T = TypeVar("T")

TRANSPORT_ERRORS: tuple[type[BaseException], ...] = (OSError, asyncio.TimeoutError, WebSocketException)
READ_ERRORS: tuple[type[BaseException], ...] = (BittensorError, *TRANSPORT_ERRORS)
OFFLINE_ERRORS: tuple[type[BaseException], ...] = (RpcConnectionError, ConnectionNotReady, *TRANSPORT_ERRORS)
I96F32_ONE = 2**32
TAO_USD_PRICE_MAX_STEP_PPB = 66_000  # the accepted TAO/USD price rises at most 66 ppm of itself per block
GAMMA_UNITS_PER_UUSD = 1_000  # TaoUsdPrice is in gamma units (10^9 per USD); 1 uusd = 1000 units
DEFAULT_SCAN_CONCURRENCY = 8
SUBMIT_ATTEMPTS = 3
RESUBMITTABLE_REJECTIONS = frozenset({"AncientBirthBlock", "BadProof"})

# Names of the client-side preflight failures of ``SetWeights`` (they carry a code, not a pallet name).
_SET_WEIGHTS_PREFLIGHT_NAMES = {
    ErrorCode.RATE_LIMITED: "SettingWeightsTooFast",
    ErrorCode.NOT_REGISTERED: "HotKeyNotRegisteredInSubNet",
    ErrorCode.NOT_AUTHORIZED: "NeuronNoValidatorPermit",
}


def accepted_tao_usd_price(state: dict[str, Any], block: int) -> int:
    """The TAO/USD price the chain accepts at ``block`` (gamma units per TAO), as ``tao_usd_price_at``:
    it falls to the feed at once and rises toward it by at most 66 ppm of itself (rounded up) per block."""
    accepted = int(state["accepted"])
    blocks = max(0, block - int(state["fed_at"]))
    step = -(-accepted * TAO_USD_PRICE_MAX_STEP_PPB // 10**9)
    return min(int(state["feed"]), accepted + step * blocks)


def _is_transport_failure(exc: BaseException) -> bool:
    return isinstance(exc, TRANSPORT_ERRORS) or isinstance(exc.__cause__, TRANSPORT_ERRORS)


def _is_state_discarded(exc: BaseException) -> bool:
    return isinstance(exc, StateDiscardedError) or isinstance(exc.__cause__, StateDiscardedError)


def _parse_extrinsic_id(extrinsic_id: str | None) -> tuple[int | None, int | None]:
    if not extrinsic_id or "-" not in extrinsic_id:
        return None, None
    block, index = extrinsic_id.split("-", 1)
    return int(block), int(index)


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    return str(value)


def _error_name(error: SdkChainError | None, fallback: str, names: dict[ErrorCode, str] | None = None) -> str:
    if error is None:
        return fallback or "UnknownError"
    if error.name:
        return error.name
    if names and error.code in names:
        return names[error.code]
    return error.code.value if error.code is not ErrorCode.UNKNOWN else (error.message or fallback)


def tx_result(result: ExtrinsicResult, names: dict[ErrorCode, str] | None = None) -> TxResult:
    """Translate an SDK ``ExtrinsicResult`` (raises ``ChainUnavailable`` if the outcome is unknown)."""
    block, index = _parse_extrinsic_id(result.extrinsic_id)
    if result.success:
        return TxResult(True, block, index, "Success", _jsonable(dict(result.data)))
    if result.data.get("submission_outcome_unknown"):
        raise ChainUnavailable(f"submission outcome unknown: {result.message}")
    return TxResult(False, block, index, _error_name(result.error, result.message, names))


class BittensorChain:
    """``ChainAdapter`` for subtensor nodes (see the module docstring for the call mapping)."""

    def __init__(
        self,
        network: str,
        endpoint: str,
        *,
        archive_endpoints: list[str] | None = None,
        wait_for_finalization: bool = False,
        shield_transactions: bool | None = None,
        scan_concurrency: int = DEFAULT_SCAN_CONCURRENCY,
        client: bt.Client | None = None,
    ) -> None:
        """``network`` is the Spare network name (``local``, ``test``, ``finney``); ``endpoint`` a bittensor
        network name or ``ws(s)://`` URL. ``archive_endpoints`` (default: none, i.e. pinned to ``endpoint``)
        serve reads of pruned state. Transactions return once included, or once finalized with
        ``wait_for_finalization``. ``shield_transactions=False`` sends ``stake_burn`` in the clear even when
        the caller asks for MEV shielding; None (the default) decides on :meth:`connect` from the chain's genesis
        (see the module docstring). Until then shielding is on."""
        self.network = network
        self._shield = shield_transactions
        self._client = client or bt.Client(
            endpoint, fallback_endpoints=[], archive_endpoints=list(archive_endpoints or [])
        )
        self._wait_for_finalization = wait_for_finalization
        self._scan = asyncio.Semaphore(max(1, scan_concurrency))

    @classmethod
    def from_settings(cls, settings: Settings) -> BittensorChain:
        """Adapter for ``settings.network``: ``chain_endpoint``, or for test and finney the network's default
        endpoint. The local network needs an explicit endpoint (the SDK's default for ``local`` falls back to
        ``$BT_CHAIN_ENDPOINT``, which may name a public chain's node). Reads of pruned state go to
        ``chain_archive_endpoints``, else to the SDK's archive pool for the network."""
        from ..config import Network

        if settings.network is Network.MOCK:
            raise ValueError("the mock network uses the fake chain")
        if settings.network is Network.LOCAL and not settings.chain_endpoint:
            raise ValueError("the local network needs an explicit chain_endpoint (SPARE_CHAIN_ENDPOINT)")
        endpoint = settings.chain_endpoint or settings.network.value
        archives = list(settings.chain_archive_endpoints) or default_archive_endpoints(settings.network.value)
        return cls(settings.network.value, endpoint, archive_endpoints=archives)

    @property
    def client(self) -> bt.Client:
        """The underlying SDK client (for :class:`BittensorAdmin`)."""
        return self._client

    @property
    def endpoint(self) -> str:
        return str(self._client.endpoint)

    # ------------------------------------------------------------------ plumbing

    async def _read(self, op: Callable[[], Awaitable[T]]) -> T:
        try:
            return await op()
        except READ_ERRORS as exc:
            if _is_state_discarded(exc):
                raise StateUnavailable(str(exc)) from exc
            raise ChainUnavailable(f"{type(exc).__name__}: {exc}") from exc

    async def submit(
        self, op: Callable[[], Awaitable[ExtrinsicResult]], names: dict[ErrorCode, str] | None = None, *,
        spend: bool = False,
    ) -> TxResult:
        """Run one SDK submission and translate its outcome (see the module docstring); ``names`` maps the
        codes of client-side refusals to the chain's error names.

        Pool rejections that prove the extrinsic was never admitted and that a fresh signature fixes
        (``AncientBirthBlock``, ``BadProof``: on fast-block chains the MEV-shield era of 8 blocks is anchored
        at a finalized head that can trail by more) are retried, one block apart, up to 3 attempts.

        With ``spend`` (a stake burn) a refusal must be proven: an SDK error that names no error and carries no
        classified code raises ``ChainUnavailable`` instead of returning a failed result. Such errors come, among
        others, after a shielded carrier was included, when the SDK cannot follow its inner extrinsic ("could not
        determine whether the shielded inner transaction expired"), so the burn may well have landed."""
        for attempt in range(1, SUBMIT_ATTEMPTS + 1):
            tx = await self._submit_once(op, names, spend=spend)
            if tx.success or tx.message not in RESUBMITTABLE_REJECTIONS or attempt == SUBMIT_ATTEMPTS:
                return tx
            logger.warning("pool rejected the extrinsic (%s), resubmitting (attempt %d)", tx.message, attempt)
            await asyncio.sleep(await self.block_time_s())
        return tx

    async def _submit_once(
        self, op: Callable[[], Awaitable[ExtrinsicResult]], names: dict[ErrorCode, str] | None, *, spend: bool
    ) -> TxResult:
        try:
            result = await op()
        except SdkChainError as exc:
            if _is_transport_failure(exc):
                raise ChainUnavailable(str(exc)) from exc
            if spend and exc.name is None and exc.code is ErrorCode.UNKNOWN:
                raise ChainUnavailable(f"spend outcome unknown: {exc}") from exc
            logger.info("transaction refused before submission: %s", exc)
            return TxResult(False, message=_error_name(exc, str(exc), names))
        except OFFLINE_ERRORS as exc:
            raise ChainUnavailable(f"{type(exc).__name__}: {exc}") from exc
        except BittensorError as exc:
            logger.info("transaction refused by the SDK: %s", exc)
            return TxResult(False, message=str(exc))
        tx = tx_result(result, names)
        if not tx.success:
            logger.info("transaction failed: %s (%s)", tx.message, result.message)
        return tx

    def _execute(self, intent: Any, signer: KeyBundle, **kwargs: Any) -> Callable[[], Awaitable[ExtrinsicResult]]:
        return lambda: self._client.execute(
            intent,
            signer,
            wait_for_inclusion=True,
            wait_for_finalization=self._wait_for_finalization,
            **kwargs,
        )

    async def _pin(self, block: int | None) -> int:
        return await self.current_block() if block is None else block

    async def query(self, item: Any, params: list[Any] | None = None, block: int | None = None) -> Any:
        """Raw storage read (an SDK ``storage`` descriptor or ``(pallet, item)``) with this adapter's error
        mapping; ``block=None`` reads the head."""
        return await self._read(lambda: self._client.query(item, params, block=block))

    async def query_map(self, item: Any, params: list[Any] | None = None) -> list[tuple[Any, Any]]:
        """Raw storage map read at the head, with this adapter's error mapping."""
        return await self._read(lambda: self._client.query_map(item, params))

    # ------------------------------------------------------------------ lifecycle and blocks

    async def connect(self) -> None:
        """Connect, and unless set explicitly, decide MEV shielding from the chain (see the module docstring)."""
        await self._read(self._client.connect)
        if self._shield is None:
            from ..config import KNOWN_PUBLIC_GENESIS, Network

            genesis = await self.genesis_hash()
            self._shield = not (self.network == Network.LOCAL.value and genesis not in KNOWN_PUBLIC_GENESIS)
        logger.info("connected to %s (%s), stake burns %s", self.network, self.endpoint,
                    "shielded" if self._shield else "unshielded")

    async def close(self) -> None:
        await self._client.close()

    async def genesis_hash(self) -> str:
        return await self.block_hash(0)

    async def current_block(self) -> int:
        return int(await self._read(self._client.block))

    async def finalized_block(self) -> int:
        return int(await self._read(self._client.finalized_block))

    async def block_hash(self, block: int) -> str:
        value = await self._read(lambda: fetch_block_hash(self._client, block))
        if not value:
            raise ChainUnavailable(f"block {block} has not been produced")
        return normalize_block_hash(str(value))

    async def block_timestamp_ms(self, block: int) -> int:
        """The block's ``Timestamp.set`` inherent, read from the raw body (no historic state needed, so this works
        on pruning nodes too). The genesis block carries no inherent; its ``Timestamp.Now`` is 0."""
        block_hash = await self.block_hash(block)
        stamp = await self._read(lambda: fetch_block_timestamp_ms(self._client, "0x" + block_hash))
        if stamp is not None:
            return stamp
        if block == 0:
            return 0
        extrinsics = await self._read(lambda: fetch_block_extrinsics(self._client, block))
        stamp = timestamp_ms_from_extrinsics(extrinsics)
        if stamp is None:
            stamp = int(await self.query(st.Timestamp.Now, None, block))
        return stamp

    async def wait_for_block(self, block: int, timeout_s: float) -> int:
        """Poll the head every half block (at least 0.1 s, at most 2 s) until it reaches ``block``."""
        interval = min(2.0, max(0.1, await self.block_time_s() / 2))

        async def reach() -> int:
            while True:
                head = await self.current_block()
                if head >= block:
                    return head
                await asyncio.sleep(interval)

        try:
            return await asyncio.wait_for(reach(), timeout_s)
        except TimeoutError as exc:
            raise TimeoutError(f"block {block} not reached within {timeout_s} s") from exc

    async def block_time_s(self) -> float:
        return float(await self._read(self._client.block_time))

    # ------------------------------------------------------------------ reads

    async def metagraph(self, netuid: int, block: int | None = None) -> MetagraphView:
        at = await self._pin(block)
        graph = await self._read(lambda: self._client.subnets.metagraph(netuid, at, commitments=False))
        if graph is None:
            raise SubnetNotFound(f"subnet {netuid} does not exist at block {at}")
        price_rao = await self._alpha_price_rao(netuid, at)
        neurons = tuple(
            NeuronView(
                uid=n.uid,
                hotkey=n.hotkey,
                coldkey=n.coldkey,
                validator_permit=n.validator_permit,
                stake_rao=n.total_stake.rao * price_rao // RAO_PER_TAO,
                incentive=float(n.incentive),
                emission_alpha_rao=n.emission.rao,
                last_update=n.last_update,
                axon=n.axon,
            )
            for n in graph.neurons
        )
        return MetagraphView(
            netuid=netuid,
            block=int(graph.block),
            owner_hotkey=graph.owner_hotkey,
            owner_coldkey=graph.owner_coldkey,
            tempo=graph.tempo,
            alpha_price_rao=price_rao,
            neurons=neurons,
        )

    async def _alpha_price_rao(self, netuid: int, block: int) -> int:
        api = rt.SwapRuntimeApi.current_alpha_price
        return int(await self._read(lambda: self._client.runtime(api, [netuid], block=block)))

    async def get_commitment(self, netuid: int, hotkey: str, block: int | None = None) -> CommitmentView | None:
        at = await self._pin(block)
        decoded = decode_commitment_record(await self.query(st.Commitments.CommitmentOf, [netuid, hotkey], at))
        return None if decoded is None else CommitmentView(hotkey=hotkey, block=decoded[0], data=decoded[1])

    async def commitment_history(
        self, netuid: int, hotkey: str, from_block: int, to_block: int
    ) -> list[CommitmentView]:
        history: list[CommitmentView] = []
        cursor = to_block
        while cursor >= max(0, from_block):
            latest = await self.get_commitment(netuid, hotkey, cursor)
            if latest is None or latest.block < from_block:
                break
            history.append(latest)
            cursor = latest.block - 1
        history.reverse()
        return history

    async def buyback_events(self, netuid: int, from_block: int, to_block: int) -> list[BuybackEvent]:
        if to_block < from_block:
            return []
        per_block = await asyncio.gather(
            *(self._buybacks_in(netuid, block) for block in range(max(0, from_block), to_block + 1))
        )
        return [event for events in per_block for event in events]

    async def _buybacks_in(self, netuid: int, block: int) -> list[BuybackEvent]:
        async with self._scan:
            block_hash = "0x" + await self.block_hash(block)
            records = await self._read(lambda: fetch_block_events(self._client, block_hash))
            signers: dict[int, str] = {}
            if needs_signers(records, netuid):
                signers = extrinsic_signers(await self._read(lambda: fetch_block_extrinsics(self._client, block)))
        return buyback_events_in_block(records, netuid=netuid, block=block, signers=signers)

    async def emission_snapshot(self, netuid: int, block: int) -> EmissionSnapshot:
        tempo, alpha_out, moving, weights = await asyncio.gather(
            self.query(st.SubtensorModule.Tempo, [netuid], block),
            self.query(st.SubtensorModule.SubnetAlphaOutEmission, [netuid], block),
            self.query(st.SubtensorModule.SubnetMovingPrice, [netuid], block),
            self._read(lambda: self._client.subnets.subnet_emission_weights(netuid, block=block)),
        )
        if weights is None:
            raise SubnetNotFound(f"subnet {netuid} has no emission weights at block {block}")
        tempo = int(tempo or 0)
        bits = int(moving["bits"]) if isinstance(moving, dict) else int(moving or 0)
        return EmissionSnapshot(
            block=block,
            tempo=tempo,
            miner_alpha_rao_per_tempo=int(alpha_out or 0) * tempo * int(weights.miner) // EMISSION_ONE,
            moving_price_rao=bits * RAO_PER_TAO // I96F32_ONE,
        )

    async def tao_usd_uusd(self, block: int | None = None) -> int | None:
        at = await self._pin(block)
        state = await self.query(st.SubtensorModule.TaoUsdPrice, None, at)
        if not state:
            return None
        return accepted_tao_usd_price(state, at) // GAMMA_UNITS_PER_UUSD

    async def gamma_spent(self, netuid: int, service_hotkey: str, hotkey: str, block: int) -> int:
        return int(await self.query(st.SubtensorModule.GammaSpent, [netuid, service_hotkey, hotkey], block) or 0)

    async def gamma_spends(self, netuid: int, service_hotkey: str, block: int) -> dict[str, int]:
        rows = await self._read(lambda: self._client.query_map(st.SubtensorModule.GammaSpent, [netuid, service_hotkey],
                                                               block=block))
        spends = {str(key[0] if isinstance(key, (tuple, list)) else key): int(units or 0) for key, units in rows}
        return {hotkey: units for hotkey, units in sorted(spends.items()) if units}

    async def account_nonce(self, ss58: str) -> int:
        account = await self.query(st.System.Account, [ss58])
        return int(account["nonce"]) if account else 0

    # ------------------------------------------------------------------ transactions

    async def set_weights(
        self, netuid: int, weights: dict[int, float], signer: KeyBundle, version_key: int = 0
    ) -> TxResult:
        check_weights(weights)
        intent = bt.SetWeights(netuid=netuid, weights=dict(weights), version_key=version_key)
        return await self.submit(self._execute(intent, signer), _SET_WEIGHTS_PREFLIGHT_NAMES)

    async def commit(self, netuid: int, data: str, signer: KeyBundle) -> TxResult:
        check_commitment_data(data)
        info, _ = commitment_info(data, encoding="utf8")
        call = bt.calls.Commitments.set_commitment(netuid=netuid, info=info)
        return await self.submit(
            lambda: self._client.submit_call(
                call,
                signer,
                signer="hotkey",
                shielded=False,
                wait_for_inclusion=True,
                wait_for_finalization=self._wait_for_finalization,
            )
        )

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
        intent = bt.StakeBurn(
            netuid=netuid,
            amount_tao=Balance.from_rao(amount_rao),
            limit_price=limit_price_rao,
            hotkey_ss58=hotkey_ss58,
        )
        execute = self._execute(intent, signer, shielded=shielded and self._shield is not False)
        return await self.submit(execute, spend=True)

    @property
    def stake_burn_nonces(self) -> int:
        """2 while stake burns are MEV-shielded (the carrier signs nonce n, the burn inside it n + 1), else 1."""
        return 1 if self._shield is False else 2

    async def serve_endpoint(self, netuid: int, ip: str, port: int, signer: KeyBundle) -> TxResult:
        axon_endpoint(ip, port)
        return await self.submit(self._execute(bt.ServeAxon(netuid=netuid, ip=ip, port=port), signer))

    async def set_service(self, netuid: int, url: str, signer: KeyBundle) -> TxResult:
        if url:
            check_service_url(url)
        hotkey = signer.hotkey_ss58 if signer.hotkey is not None else None
        intent = bt.SetService(netuid=netuid, url=url, hotkey_ss58=hotkey)
        return await self.submit(self._execute(intent, signer))
