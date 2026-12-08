"""``spare-fakechain``: one :class:`FakeChain` served over HTTP so a multi-process demo shares it.

The API is JSON RPC over ``POST /rpc/<method>`` with ``{"params": {...}}`` and answers
``{"result": ...}``. Methods are exactly the ``ChainAdapter``, ``ChainAdmin`` and ``FakeChainControl``
methods. Signers travel as SS58 addresses only (``{"coldkey": ss58, "hotkey": ss58 | null}``): the fake
chain never verifies signatures, so this server must only ever run on a dev machine. Errors answer with
``{"error": {"type", "message", "name"}}`` and a status code (503 ``chain_unavailable``, 410
``state_unavailable``, 404 ``subnet_not_found``, 409 ``admin_error``, 504 ``timeout``, 400
``invalid_argument``); :class:`spare.chain.remote_fake.RemoteFakeChain` turns them back into exceptions.

Run ``spare-fakechain --host 127.0.0.1 --port 8790 --block-time 0.25``.
"""

from __future__ import annotations

import argparse
import dataclasses
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from . import AdminError, SubnetNotFound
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
from .fake import FakeChain, wall_clock_ms
from .keys import KeyBundle

logger = logging.getLogger(__name__)

DEFAULT_PORT = 8790

# --------------------------------------------------------------------------- wire format


@dataclasses.dataclass(frozen=True)
class Address:
    """Public view of an account: all the fake chain ever reads from a key."""

    ss58_address: str


def encode_signer(bundle: KeyBundle) -> dict[str, str | None]:
    """Addresses of a key bundle (the private keys never leave the process)."""
    hotkey = bundle.hotkey_ss58 if bundle.hotkey is not None else None
    return {"coldkey": bundle.coldkey_ss58, "hotkey": hotkey}


def decode_signer(value: Any) -> KeyBundle:
    if not isinstance(value, dict) or not isinstance(value.get("coldkey"), str):
        raise ValueError("signer must be {'coldkey': ss58, 'hotkey': ss58 | null}")
    hotkey = value.get("hotkey")
    return KeyBundle(
        coldkey=None,
        coldkeypub=Address(value["coldkey"]),
        hotkey=Address(hotkey) if isinstance(hotkey, str) else None,
    )


def encode(value: Any) -> Any:
    """JSON value of a result (dataclasses become dicts, tuples lists)."""
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: encode(getattr(value, f.name)) for f in dataclasses.fields(value)}
    if isinstance(value, (list, tuple)):
        return [encode(v) for v in value]
    if isinstance(value, dict):
        return {str(k): encode(v) for k, v in value.items()}
    return value


def decode_metagraph(value: dict) -> MetagraphView:
    neurons = tuple(NeuronView(**n) for n in value["neurons"])
    return MetagraphView(**{**value, "neurons": neurons})


def decode_tx(value: dict) -> TxResult:
    return TxResult(**value)


def decode_commitment(value: dict | None) -> CommitmentView | None:
    return None if value is None else CommitmentView(**value)


def decode_buyback(value: dict) -> BuybackEvent:
    return BuybackEvent(**value)


def decode_emission(value: dict) -> EmissionSnapshot:
    return EmissionSnapshot(**value)


# --------------------------------------------------------------------------- dispatch

Handler = Callable[[FakeChain, dict[str, Any]], Awaitable[Any]]


def _int(params: dict[str, Any], name: str) -> int:
    value = params[name]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    return value


def _opt_int(params: dict[str, Any], name: str) -> int | None:
    return None if params.get(name) is None else _int(params, name)


def _str(params: dict[str, Any], name: str) -> str:
    value = params[name]
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    return value


def _weights(params: dict[str, Any]) -> dict[int, float]:
    raw = params["weights"]
    if not isinstance(raw, dict):
        raise ValueError("weights must be an object {uid: weight}")
    return {int(uid): float(w) for uid, w in raw.items()}


HANDLERS: dict[str, Handler] = {
    # ChainAdapter
    "genesis_hash": lambda c, p: c.genesis_hash(),
    "current_block": lambda c, p: c.current_block(),
    "finalized_block": lambda c, p: c.finalized_block(),
    "block_hash": lambda c, p: c.block_hash(_int(p, "block")),
    "block_timestamp_ms": lambda c, p: c.block_timestamp_ms(_int(p, "block")),
    "wait_for_block": lambda c, p: c.wait_for_block(_int(p, "block"), float(p["timeout_s"])),
    "block_time_s": lambda c, p: c.block_time_s(),
    "metagraph": lambda c, p: c.metagraph(_int(p, "netuid"), _opt_int(p, "block")),
    "set_weights": lambda c, p: c.set_weights(
        _int(p, "netuid"), _weights(p), decode_signer(p["signer"]), _int(p, "version_key")
    ),
    "commit": lambda c, p: c.commit(_int(p, "netuid"), _str(p, "data"), decode_signer(p["signer"])),
    "get_commitment": lambda c, p: c.get_commitment(_int(p, "netuid"), _str(p, "hotkey"), _opt_int(p, "block")),
    "commitment_history": lambda c, p: c.commitment_history(
        _int(p, "netuid"), _str(p, "hotkey"), _int(p, "from_block"), _int(p, "to_block")
    ),
    "stake_burn": lambda c, p: c.stake_burn(
        _int(p, "netuid"),
        _int(p, "amount_rao"),
        decode_signer(p["signer"]),
        hotkey_ss58=_str(p, "hotkey_ss58"),
        limit_price_rao=_opt_int(p, "limit_price_rao"),
        shielded=bool(p.get("shielded", True)),
    ),
    "buyback_events": lambda c, p: c.buyback_events(_int(p, "netuid"), _int(p, "from_block"), _int(p, "to_block")),
    "emission_snapshot": lambda c, p: c.emission_snapshot(_int(p, "netuid"), _int(p, "block")),
    "tao_usd_uusd": lambda c, p: c.tao_usd_uusd(_opt_int(p, "block")),
    "gamma_spent": lambda c, p: c.gamma_spent(
        _int(p, "netuid"), _str(p, "service_hotkey"), _str(p, "hotkey"), _int(p, "block")
    ),
    "gamma_spends": lambda c, p: c.gamma_spends(_int(p, "netuid"), _str(p, "service_hotkey"), _int(p, "block")),
    "account_nonce": lambda c, p: c.account_nonce(_str(p, "ss58")),
    "serve_endpoint": lambda c, p: c.serve_endpoint(
        _int(p, "netuid"), _str(p, "ip"), _int(p, "port"), decode_signer(p["signer"])
    ),
    "set_service": lambda c, p: c.set_service(_int(p, "netuid"), _str(p, "url"), decode_signer(p["signer"])),
    # ChainAdmin
    "ensure_subnet": lambda c, p: c.ensure_subnet(decode_signer(p["owner"])),
    "register": lambda c, p: c.register(_int(p, "netuid"), decode_signer(p["who"])),
    "fund": lambda c, p: c.fund(_str(p, "ss58"), _int(p, "amount_rao")),
    "add_stake": lambda c, p: c.add_stake(_int(p, "netuid"), decode_signer(p["who"]), _int(p, "amount_rao")),
    "sudo_set": lambda c, p: c.sudo_set(_int(p, "netuid"), _str(p, "name"), p["value"]),
    "mint_gamma": lambda c, p: c.mint_gamma(_int(p, "netuid"), decode_signer(p["who"]), _int(p, "amount_rao")),
    # FakeChainControl
    "mine": lambda c, p: c.mine(_int(p, "n")),
    "set_block_time": lambda c, p: c.set_block_time(float(p["seconds"])),
    "set_unavailable": lambda c, p: c.set_unavailable(bool(p["unavailable"])),
    "set_tao_usd": lambda c, p: c.set_tao_usd(_opt_int(p, "uusd_per_tao")),
    "set_alpha_price": lambda c, p: c.set_alpha_price(
        _int(p, "netuid"), _int(p, "price_rao"), _opt_int(p, "moving_price_rao")
    ),
    "set_miner_emission": lambda c, p: c.set_miner_emission(_int(p, "netuid"), _int(p, "alpha_rao_per_tempo")),
    "spend_gamma": lambda c, p: c.spend_gamma(
        _int(p, "netuid"), _str(p, "service_hotkey"), _str(p, "hotkey"), _int(p, "units")
    ),
    "set_state_pruning": lambda c, p: c.set_state_pruning(_opt_int(p, "keep_blocks")),
    "set_finality_lag": lambda c, p: c.set_finality_lag(_int(p, "blocks")),
    "service_url": lambda c, p: c.service_url(_int(p, "netuid"), _str(p, "hotkey")),
}


def _error(status: int, kind: str, message: str, name: str | None = None) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": {"type": kind, "message": message, "name": name}})


async def _dispatch(chain: FakeChain, method: str, params: dict[str, Any]) -> JSONResponse:
    handler = HANDLERS.get(method)
    if handler is None:
        return _error(404, "unknown_method", f"unknown method {method!r}")
    try:
        result = await handler(chain, params)
    except ChainUnavailable as exc:
        return _error(503, "chain_unavailable", str(exc))
    except StateUnavailable as exc:
        return _error(410, "state_unavailable", str(exc))
    except SubnetNotFound as exc:
        return _error(404, "subnet_not_found", str(exc))
    except AdminError as exc:
        return _error(409, "admin_error", str(exc), exc.name)
    except TimeoutError as exc:
        return _error(504, "timeout", str(exc))
    except (KeyError, TypeError, ValueError) as exc:
        return _error(400, "invalid_argument", f"{type(exc).__name__}: {exc}")
    return JSONResponse(content={"result": encode(result)})


def create_app(chain: FakeChain, *, manage_lifecycle: bool = True) -> FastAPI:
    """The HTTP app serving ``chain``. With ``manage_lifecycle`` the app's lifespan connects the chain
    (starting auto-mining) and closes it on shutdown."""

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if manage_lifecycle:
            await chain.connect()
        try:
            yield
        finally:
            if manage_lifecycle:
                await chain.close()

    app = FastAPI(title="spare-fakechain", lifespan=lifespan)

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {"ok": True, "network": chain.network}

    @app.post("/rpc/{method}")
    async def rpc(method: str, request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except ValueError:
            return _error(400, "invalid_argument", "body must be JSON")
        params = body.get("params", {}) if isinstance(body, dict) else None
        if not isinstance(params, dict):
            return _error(400, "invalid_argument", "body must be {'params': {...}}")
        return await _dispatch(chain, method, params)

    return app


def main(argv: list[str] | None = None) -> None:
    """Entry point of ``spare-fakechain``."""
    import uvicorn

    from ..config import load_settings

    parser = argparse.ArgumentParser(prog="spare-fakechain", description="Serve one in-memory fake chain over HTTP.")
    parser.add_argument("--host", default="127.0.0.1", help="listen address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"listen port (default {DEFAULT_PORT})")
    parser.add_argument("--block-time", type=float, default=None, help="seconds per block (default: settings)")
    parser.add_argument("--seed", default="spare-fakechain", help="genesis seed (default spare-fakechain)")
    args = parser.parse_args(argv)
    block_time = args.block_time if args.block_time is not None else load_settings().fake_block_time_s
    if block_time <= 0:
        parser.error("--block-time must be positive")

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    chain = FakeChain(seed=args.seed, block_time_s=block_time, auto_mine=True, clock=wall_clock_ms)
    logger.info("spare-fakechain on %s:%d, block time %.3f s", args.host, args.port, block_time)
    uvicorn.run(create_app(chain), host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
