"""HTTP client of the ``spare-fakechain`` server: ``ChainAdapter`` + ``ChainAdmin`` + ``FakeChainControl``.

Every component of a multi-process demo (gateway, validators, miner hosts) talks to the same fake chain
through a :class:`RemoteFakeChain`. Signers are sent as SS58 addresses only; the fake chain does not verify
signatures (see :mod:`spare.chain.fake_server`). Transport failures and 5xx answers raise
``ChainUnavailable``; the server's typed errors are raised again as the same exception types.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from . import AdminError, SubnetNotFound
from .adapter import (
    BuybackEvent,
    ChainError,
    ChainUnavailable,
    CommitmentView,
    EmissionSnapshot,
    MetagraphView,
    StateUnavailable,
    TxResult,
)
from .fake import FAKE_NETWORK
from .fake_server import (
    decode_buyback,
    decode_commitment,
    decode_emission,
    decode_metagraph,
    decode_tx,
    encode_signer,
)
from .keys import KeyBundle

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT_S = 10.0
WAIT_MARGIN_S = 5.0


class RemoteFakeChain:
    """A :class:`spare.chain.fake.FakeChain` behind ``spare-fakechain``, used over HTTP."""

    network: str = FAKE_NETWORK
    stake_burn_nonces: int = 1  # the fake never MEV-shields

    def __init__(
        self,
        base_url: str,
        *,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        """``transport`` lets tests serve the app in process (``httpx.ASGITransport``)."""
        self._base_url = base_url.rstrip("/")
        self._timeout_s = timeout_s
        self._transport = transport
        self._client: httpx.AsyncClient | None = None

    async def connect(self) -> None:
        await self._http()

    async def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=self._base_url, timeout=self._timeout_s, transport=self._transport
            )
        return self._client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def _call(self, method: str, *, http_timeout_s: float | None = None, **params: Any) -> Any:
        client = await self._http()
        try:
            response = await client.post(
                f"/rpc/{method}", json={"params": params}, timeout=http_timeout_s or self._timeout_s
            )
        except httpx.HTTPError as exc:
            raise ChainUnavailable(f"fake chain server unreachable: {exc}") from exc
        try:
            body = response.json()
        except ValueError as exc:
            raise ChainUnavailable(f"fake chain server answered {response.status_code} without JSON") from exc
        if response.is_success:
            return body["result"]
        _raise(response.status_code, body.get("error") or {})

    # ------------------------------------------------------------------ ChainAdapter

    async def genesis_hash(self) -> str:
        return str(await self._call("genesis_hash"))

    async def current_block(self) -> int:
        return int(await self._call("current_block"))

    async def finalized_block(self) -> int:
        return int(await self._call("finalized_block"))

    async def block_hash(self, block: int) -> str:
        return str(await self._call("block_hash", block=block))

    async def block_timestamp_ms(self, block: int) -> int:
        return int(await self._call("block_timestamp_ms", block=block))

    async def wait_for_block(self, block: int, timeout_s: float) -> int:
        reached = await self._call(
            "wait_for_block", http_timeout_s=timeout_s + WAIT_MARGIN_S, block=block, timeout_s=timeout_s
        )
        return int(reached)

    async def block_time_s(self) -> float:
        return float(await self._call("block_time_s"))

    async def metagraph(self, netuid: int, block: int | None = None) -> MetagraphView:
        return decode_metagraph(await self._call("metagraph", netuid=netuid, block=block))

    async def set_weights(
        self, netuid: int, weights: dict[int, float], signer: KeyBundle, version_key: int = 0
    ) -> TxResult:
        payload = {str(uid): float(w) for uid, w in weights.items()}
        return decode_tx(
            await self._call(
                "set_weights", netuid=netuid, weights=payload, signer=encode_signer(signer), version_key=version_key
            )
        )

    async def commit(self, netuid: int, data: str, signer: KeyBundle) -> TxResult:
        return decode_tx(await self._call("commit", netuid=netuid, data=data, signer=encode_signer(signer)))

    async def get_commitment(self, netuid: int, hotkey: str, block: int | None = None) -> CommitmentView | None:
        return decode_commitment(await self._call("get_commitment", netuid=netuid, hotkey=hotkey, block=block))

    async def commitment_history(
        self, netuid: int, hotkey: str, from_block: int, to_block: int
    ) -> list[CommitmentView]:
        rows = await self._call(
            "commitment_history", netuid=netuid, hotkey=hotkey, from_block=from_block, to_block=to_block
        )
        return [CommitmentView(**row) for row in rows]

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
        return decode_tx(
            await self._call(
                "stake_burn",
                netuid=netuid,
                amount_rao=amount_rao,
                signer=encode_signer(signer),
                hotkey_ss58=hotkey_ss58,
                limit_price_rao=limit_price_rao,
                shielded=shielded,
            )
        )

    async def buyback_events(self, netuid: int, from_block: int, to_block: int) -> list[BuybackEvent]:
        rows = await self._call("buyback_events", netuid=netuid, from_block=from_block, to_block=to_block)
        return [decode_buyback(row) for row in rows]

    async def emission_snapshot(self, netuid: int, block: int) -> EmissionSnapshot:
        return decode_emission(await self._call("emission_snapshot", netuid=netuid, block=block))

    async def tao_usd_uusd(self, block: int | None = None) -> int | None:
        value = await self._call("tao_usd_uusd", block=block)
        return None if value is None else int(value)

    async def gamma_spent(self, netuid: int, service_hotkey: str, hotkey: str, block: int) -> int:
        return int(
            await self._call("gamma_spent", netuid=netuid, service_hotkey=service_hotkey, hotkey=hotkey, block=block)
        )

    async def gamma_spends(self, netuid: int, service_hotkey: str, block: int) -> dict[str, int]:
        spends = await self._call("gamma_spends", netuid=netuid, service_hotkey=service_hotkey, block=block)
        return {str(hotkey): int(units) for hotkey, units in spends.items()}

    async def account_nonce(self, ss58: str) -> int:
        return int(await self._call("account_nonce", ss58=ss58))

    async def serve_endpoint(self, netuid: int, ip: str, port: int, signer: KeyBundle) -> TxResult:
        return decode_tx(
            await self._call("serve_endpoint", netuid=netuid, ip=ip, port=port, signer=encode_signer(signer))
        )

    async def set_service(self, netuid: int, url: str, signer: KeyBundle) -> TxResult:
        return decode_tx(await self._call("set_service", netuid=netuid, url=url, signer=encode_signer(signer)))

    # ------------------------------------------------------------------ ChainAdmin

    async def ensure_subnet(self, owner: KeyBundle) -> int:
        return int(await self._call("ensure_subnet", owner=encode_signer(owner)))

    async def register(self, netuid: int, who: KeyBundle) -> int:
        return int(await self._call("register", netuid=netuid, who=encode_signer(who)))

    async def fund(self, ss58: str, amount_rao: int) -> None:
        await self._call("fund", ss58=ss58, amount_rao=amount_rao)

    async def add_stake(self, netuid: int, who: KeyBundle, amount_rao: int) -> None:
        await self._call("add_stake", netuid=netuid, who=encode_signer(who), amount_rao=amount_rao)

    async def sudo_set(self, netuid: int, name: str, value: int | bool) -> None:
        await self._call("sudo_set", netuid=netuid, name=name, value=value)

    async def mint_gamma(self, netuid: int, who: KeyBundle, amount_rao: int) -> TxResult:
        return decode_tx(await self._call("mint_gamma", netuid=netuid, who=encode_signer(who), amount_rao=amount_rao))

    # ------------------------------------------------------------------ FakeChainControl

    async def mine(self, n: int = 1) -> int:
        return int(await self._call("mine", n=n))

    async def set_block_time(self, seconds: float) -> None:
        await self._call("set_block_time", seconds=seconds)

    async def set_unavailable(self, unavailable: bool) -> None:
        await self._call("set_unavailable", unavailable=unavailable)

    async def set_tao_usd(self, uusd_per_tao: int | None) -> None:
        await self._call("set_tao_usd", uusd_per_tao=uusd_per_tao)

    async def set_alpha_price(self, netuid: int, price_rao: int, moving_price_rao: int | None = None) -> None:
        await self._call("set_alpha_price", netuid=netuid, price_rao=price_rao, moving_price_rao=moving_price_rao)

    async def set_miner_emission(self, netuid: int, alpha_rao_per_tempo: int) -> None:
        await self._call("set_miner_emission", netuid=netuid, alpha_rao_per_tempo=alpha_rao_per_tempo)

    async def spend_gamma(self, netuid: int, service_hotkey: str, hotkey: str, units: int) -> TxResult:
        return decode_tx(
            await self._call("spend_gamma", netuid=netuid, service_hotkey=service_hotkey, hotkey=hotkey, units=units)
        )

    async def set_state_pruning(self, keep_blocks: int | None) -> None:
        await self._call("set_state_pruning", keep_blocks=keep_blocks)

    async def set_finality_lag(self, blocks: int) -> None:
        await self._call("set_finality_lag", blocks=blocks)

    async def service_url(self, netuid: int, hotkey: str) -> str | None:
        value = await self._call("service_url", netuid=netuid, hotkey=hotkey)
        return None if value is None else str(value)


def _raise(status: int, error: dict[str, Any]) -> None:
    kind = error.get("type")
    message = str(error.get("message") or f"fake chain server answered {status}")
    if kind == "state_unavailable":
        raise StateUnavailable(message)
    if kind == "subnet_not_found":
        raise SubnetNotFound(message)
    if kind == "admin_error":
        raise AdminError(message, error.get("name"))
    if kind == "timeout":
        raise TimeoutError(message)
    if kind == "invalid_argument":
        raise ValueError(message)
    if kind == "unknown_method":
        raise ChainError(message)
    raise ChainUnavailable(message)
