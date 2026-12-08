"""``ChainAdmin`` for a subtensor **localnet** (``subtensor-localnet``), driven by the dev sudo key.

Every call first checks, once per instance, that the node is a private dev chain: the genesis hash must not
be Finney's or testnet's (``spare.config.KNOWN_PUBLIC_GENESIS``), the endpoint host must be local
(``localhost``, ``127.0.0.1``, ``::1``, ``*.localhost``, ``host.docker.internal``) and the settings must name a
dev network. Anything else raises :class:`LocalnetOnly` before a key is created. The faucet and sudo key is
``//Alice`` (localnet's sudo, verified with the ``Sudo.Key`` read), built through
:func:`spare.chain.keys.keypair_from_dev_uri`, which refuses non-dev networks a second time.

Verified on ``subtensor-localnet:v498`` (fast blocks): ``RegisterSubnet`` lands as netuid 2 (0 and 1 exist),
``StartCall`` works at once (``StartCallDelay`` 0). MEV-shielded submissions are unreliable on fast blocks: the
SDK anchors the 8-block shield era at the finalized head, which trails the best block by 5-8 blocks, so the pool
answers ``AncientBirthBlock`` or ``BadProof``; registration therefore uses the raw ``burned_register`` call
unshielded (a private dev chain has no MEV to fear). Owner-only and
root-only hyperparameters go through ``Sudo.sudo``; ``AddStake`` needs slippage protection off on a fresh
pool; the TAO/USD oracle is ``//Alice`` (set with ``sudo_set_tao_usd_price_oracle``) and a feed is accepted
for 300 blocks, so ``mint_gamma`` re-feeds when the last feed is older than 200 blocks.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlsplit

import bittensor as bt
from bittensor._generated import storage as st
from bittensor.balance import Balance
from bittensor.result import ExtrinsicResult

from ..config import KNOWN_PUBLIC_GENESIS, Settings
from . import SUDO_PARAMETERS, AdminError
from .adapter import TxResult
from .bittensor_adapter import BittensorChain
from .keys import KeyBundle, keypair_from_dev_uri

logger = logging.getLogger(__name__)

FAUCET_URI = "//Alice"
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "host.docker.internal"})
TAO_USD_REFEED_AFTER_BLOCKS = 200
GAMMA_UNITS_PER_UUSD = 1_000
FREEZE_WINDOW_ERROR = "AdminActionProhibitedDuringWeightsWindow"


class LocalnetOnly(AdminError):
    """Refused: the node is not a private, local dev chain."""


def is_local_endpoint(endpoint: str) -> bool:
    """Whether a ``ws(s)://`` endpoint points at this machine."""
    host = (urlsplit(endpoint).hostname or "").lower()
    return host in LOCAL_HOSTS or host.endswith(".localhost")


class BittensorAdmin:
    """Bootstrap operations on a localnet (see the module docstring for the safety checks)."""

    def __init__(self, chain: BittensorChain, settings: Settings) -> None:
        self._chain = chain
        self._settings = settings
        self._checked = False
        self._faucet: Any = None
        self._faucet_lock = asyncio.Lock()

    # ------------------------------------------------------------------ guards and plumbing

    async def _ensure_localnet(self) -> Any:
        """Check the chain once; return the faucet/sudo keypair."""
        if not self._checked:
            if not self._settings.is_dev_network:
                raise LocalnetOnly(f"chain admin is refused on the {self._settings.network.value} network")
            if not is_local_endpoint(self._chain.endpoint):
                raise LocalnetOnly(f"chain admin is refused on the non-local endpoint {self._chain.endpoint}")
            genesis = await self._chain.genesis_hash()
            if genesis in KNOWN_PUBLIC_GENESIS:
                raise LocalnetOnly("chain admin is refused on a public chain (genesis matches finney or testnet)")
            self._faucet = keypair_from_dev_uri(FAUCET_URI, self._settings)
            sudo_key = await self._chain.query(("Sudo", "Key"))
            if str(sudo_key) != self._faucet.ss58_address:
                raise LocalnetOnly("the dev faucet is not this chain's sudo key")
            self._checked = True
        return self._faucet

    @property
    def _client(self) -> bt.Client:
        return self._chain.client

    async def _run(self, operation: str, submit: Callable[[], Awaitable[ExtrinsicResult]]) -> TxResult:
        result = await self._chain.submit(submit)
        if not result.success:
            logger.warning("%s failed: %s", operation, result.message)
        return result

    async def _checked_run(self, operation: str, submit: Callable[[], Awaitable[ExtrinsicResult]]) -> TxResult:
        result = await self._run(operation, submit)
        if not result.success:
            raise AdminError(f"{operation} failed: {result.message}", result.message)
        return result

    async def _sudo(self, operation: str, call: Any) -> TxResult:
        faucet = await self._ensure_localnet()

        async def submit() -> ExtrinsicResult:
            inner = await self._client.compose(call)
            return await self._client.submit_call(bt.calls.Sudo.sudo(call=inner), faucet, wait_for_finalization=False)

        async with self._faucet_lock:
            return await self._run(operation, submit)

    async def _execute(self, intent: Any, wallet: Any, **kwargs: Any) -> Callable[[], Awaitable[ExtrinsicResult]]:
        await self._ensure_localnet()
        return lambda: self._client.execute(intent, wallet, wait_for_finalization=False, **kwargs)

    # ------------------------------------------------------------------ ChainAdmin

    async def ensure_subnet(self, owner: KeyBundle) -> int:
        await self._ensure_localnet()
        owners = dict(await self._chain.query_map(st.SubtensorModule.SubnetOwner))
        owner_hotkeys = dict(await self._chain.query_map(st.SubtensorModule.SubnetOwnerHotkey))
        for netuid, coldkey in sorted(owners.items()):
            same_owner = str(coldkey) == owner.coldkey_ss58 and owner_hotkeys.get(netuid) == owner.hotkey_ss58
            if int(netuid) != 0 and same_owner:
                await self._start(int(netuid), owner)
                return int(netuid)
        submit = await self._execute(bt.RegisterSubnet(hotkey_ss58=owner.hotkey_ss58), owner)
        result = await self._checked_run("register_network", submit)
        netuid = int(result.data["netuid"])
        await self._start(netuid, owner)
        logger.info("registered subnet %d on localnet", netuid)
        return netuid

    async def _start(self, netuid: int, owner: KeyBundle) -> None:
        started = await self._chain.query(st.SubtensorModule.FirstEmissionBlockNumber, [netuid])
        if started is None:
            await self._checked_run("start_call", await self._execute(bt.StartCall(netuid=netuid), owner))

    async def register(self, netuid: int, who: KeyBundle) -> int:
        uid = await self._uid(netuid, who.hotkey_ss58)
        if uid is None:
            call = bt.calls.SubtensorModule.burned_register(netuid=netuid, hotkey=who.hotkey_ss58)
            await self._checked_run(
                "burned_register",
                lambda: self._client.submit_call(call, who, shielded=False, wait_for_finalization=False),
            )
            uid = await self._uid(netuid, who.hotkey_ss58)
        if uid is None:
            raise AdminError(f"{who.hotkey_ss58} is not registered on netuid {netuid} after burned_register")
        return uid

    async def _uid(self, netuid: int, hotkey: str) -> int | None:
        await self._ensure_localnet()
        value = await self._chain.query(st.SubtensorModule.Uids, [netuid, hotkey])
        return None if value is None else int(value)

    async def fund(self, ss58: str, amount_rao: int) -> None:
        if amount_rao <= 0:
            raise ValueError("amount_rao must be positive")
        faucet = await self._ensure_localnet()
        intent = bt.Transfer(dest_ss58=ss58, amount_tao=Balance.from_rao(amount_rao))
        async with self._faucet_lock:
            await self._checked_run("transfer", await self._execute(intent, faucet))

    async def add_stake(self, netuid: int, who: KeyBundle, amount_rao: int) -> None:
        intent = bt.AddStake(
            hotkey_ss58=who.hotkey_ss58,
            netuid=netuid,
            amount_tao=Balance.from_rao(amount_rao),
            slippage_protection=False,
        )
        await self._checked_run("add_stake", await self._execute(intent, who))

    async def sudo_set(self, netuid: int, name: str, value: int | bool) -> None:
        if name not in SUDO_PARAMETERS:
            raise ValueError(f"unknown sudo parameter {name!r}")
        if name == "tao_usd_uusd":
            await self._feed_tao_usd(int(value))
            return
        for call in _sudo_calls(netuid, name, value):
            result = await self._sudo(f"sudo_set {name}", call)
            if not result.success and result.message == FREEZE_WINDOW_ERROR:
                await self._wait_out_freeze_window(netuid)
                result = await self._sudo(f"sudo_set {name}", call)
            if not result.success:
                raise AdminError(f"sudo_set {name} failed: {result.message}", result.message)
        logger.info("localnet netuid %d: %s = %s", netuid, name, value)

    async def _wait_out_freeze_window(self, netuid: int) -> None:
        """Owner and admin changes are refused in the last blocks of an epoch: wait for the next epoch."""
        tempo = int(await self._chain.query(st.SubtensorModule.Tempo, [netuid]) or 0)
        head = await self._chain.current_block()
        timeout_s = (tempo + 4) * await self._chain.block_time_s() + 5
        await self._chain.wait_for_block(head + tempo + 2, timeout_s=timeout_s)

    async def _feed_tao_usd(self, uusd_per_tao: int) -> None:
        if uusd_per_tao <= 0:
            raise ValueError("tao_usd_uusd must be positive")
        faucet = await self._ensure_localnet()
        oracle = await self._chain.query(st.SubtensorModule.TaoUsdPriceOracle)
        if str(oracle) != faucet.ss58_address:
            call = bt.calls.AdminUtils.sudo_set_tao_usd_price_oracle(oracle=faucet.ss58_address)
            result = await self._sudo("sudo_set_tao_usd_price_oracle", call)
            if not result.success:
                raise AdminError(f"setting the TAO/USD oracle failed: {result.message}", result.message)
        feed = bt.calls.SubtensorModule.feed_tao_usd_price(price=uusd_per_tao * GAMMA_UNITS_PER_UUSD)
        async with self._faucet_lock:
            await self._checked_run(
                "feed_tao_usd_price",
                lambda: self._client.submit_call(feed, faucet, wait_for_finalization=False),
            )

    async def mint_gamma(self, netuid: int, who: KeyBundle, amount_rao: int) -> TxResult:
        await self._refresh_tao_usd_feed()
        intent = bt.MintGamma(netuid=netuid, hotkey_ss58=who.hotkey_ss58, amount_tao=Balance.from_rao(amount_rao))
        return await self._run("mint_gamma", await self._execute(intent, who))

    async def _refresh_tao_usd_feed(self) -> None:
        """Re-feed the last TAO/USD price when it is close to the 300-block staleness limit."""
        await self._ensure_localnet()
        state = await self._chain.query(st.SubtensorModule.TaoUsdPrice)
        if not state:
            return
        head = await self._chain.current_block()
        if head - int(state["fed_at"]) > TAO_USD_REFEED_AFTER_BLOCKS:
            await self._feed_tao_usd(int(state["feed"]) // GAMMA_UNITS_PER_UUSD)


def _sudo_calls(netuid: int, name: str, value: int | bool) -> list[Any]:
    """The root calls behind one ``sudo_set`` parameter (``tao_usd_uusd`` is a feed, handled apart)."""
    admin = bt.calls.AdminUtils
    number = int(value)
    builders: dict[str, Callable[[], list[Any]]] = {
        "weights_set_rate_limit": lambda: [
            admin.sudo_set_weights_set_rate_limit(netuid=netuid, weights_set_rate_limit=number)
        ],
        "commit_reveal_weights_enabled": lambda: [
            admin.sudo_set_commit_reveal_weights_enabled(netuid=netuid, enabled=bool(value))
        ],
        "commit_reveal_period": lambda: [admin.sudo_set_commit_reveal_weights_interval(netuid=netuid, interval=number)],
        "tempo": lambda: [admin.sudo_set_tempo(netuid=netuid, tempo=number)],
        "commitments_max_space": lambda: [bt.calls.Commitments.set_max_space(new_limit=number)],
        "serving_rate_limit": lambda: [admin.sudo_set_serving_rate_limit(netuid=netuid, serving_rate_limit=number)],
        "max_allowed_validators": lambda: [
            admin.sudo_set_max_allowed_validators(netuid=netuid, max_allowed_validators=number)
        ],
        "weights_version_key": lambda: [admin.sudo_set_weights_version_key(netuid=netuid, weights_version_key=number)],
        "admin_freeze_window": lambda: [admin.sudo_set_admin_freeze_window(window=number)],
        "gamma_enabled": lambda: (
            ([admin.sudo_set_gamma_enabled(enabled=True)] if value else [])
            + [admin.sudo_set_subnet_gamma_enabled(netuid=netuid, enabled=bool(value))]
        ),
    }
    return builders[name]()
