"""Optional public fallback endpoint of a miner host (``MinerConfig.public_listen``, docs/ARCHITECTURE.md §8).

Validators normally get bundles and nonce answers over their probe link. A host may also serve them directly:

* ``GET /v1/bundles`` -> the host's current :class:`~spare.protocol.attest.AttestationBundle` list
* ``POST /v1/nonce`` (:data:`~spare.protocol.hub.PUBLIC_NONCE_PATH`, :class:`~spare.protocol.attest.NonceRequest`)
  -> :class:`~spare.protocol.attest.NonceResponse`

Both are btauth-signed requests bound to the miner hotkey; the caller must hold a validator permit on the subnet
(read from a cached metagraph) or be listed as a static validator. A nonce may only be bound to the caller's own
hotkey, and a caller beyond its nonce budget for a phone gets 429 (:meth:`~spare.miner.fleet.Fleet.answer_nonce`).
Request bodies above :data:`MAX_BODY_BYTES` are refused (413) before they are read in full, and beyond
:data:`MAX_CONCURRENT_REQUESTS` requests at once the rest are answered 503 before their body is read or their
signature checked (uvicorn's own ``limit_concurrency`` would log a warning for each of them). The endpoint is plain
HTTP, so the bundles (serial chains) are served only with ``MinerConfig.plaintext_bundles``. It is advertised on
chain with ``serve_endpoint`` (``ServeAxon``) at startup.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from collections.abc import Callable, Iterable
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, status
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from ..chain import ChainError
from ..chain.adapter import ChainAdapter, MetagraphView
from ..net.btauth import NonceStore, btauth_dependency
from ..protocol.attest import AttestationBundle, NonceRequest, NonceResponse
from ..protocol.hub import PUBLIC_NONCE_PATH, SignNonce
from .asgi import split_listen
from .fleet import NONCE_BUSY, NONCE_RATE_LIMITED, NONCE_UNKNOWN_DEVICE, Fleet

log = logging.getLogger(__name__)

BUNDLES_PATH = "/v1/bundles"
MAX_BODY_BYTES = 4096  # a NonceRequest is about 250 bytes
MAX_CONCURRENT_REQUESTS = 1024  # well above what validators need: each holds one signature per phone at a time
_NONCE_ERROR_STATUS = {NONCE_UNKNOWN_DEVICE: status.HTTP_404_NOT_FOUND, "timeout": status.HTTP_504_GATEWAY_TIMEOUT,
                       NONCE_BUSY: status.HTTP_429_TOO_MANY_REQUESTS,
                       NONCE_RATE_LIMITED: status.HTTP_429_TOO_MANY_REQUESTS}


class InFlightLimit:
    """ASGI middleware: at most ``limit`` HTTP requests in the app at once; any more is answered 503 at once."""

    def __init__(self, app: ASGIApp, limit: int) -> None:
        self._app = app
        self._limit = limit
        self._active = 0

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        if self._active >= self._limit:
            await PlainTextResponse("too many requests at once\n", status.HTTP_503_SERVICE_UNAVAILABLE)(
                scope, receive, send)
            return
        self._active += 1
        try:
            await self._app(scope, receive, send)
        finally:
            self._active -= 1


class PermitCache:
    """Which hotkeys hold a validator permit, from a metagraph read at most every ``ttl_s`` seconds. On a chain
    failure the last good view is kept; with none, only ``extra`` hotkeys are allowed."""

    def __init__(self, chain: ChainAdapter, netuid: int, *, ttl_s: float = 30.0, extra: Iterable[str] = ()) -> None:
        self._chain = chain
        self._netuid = netuid
        self._ttl_s = ttl_s
        self._extra = frozenset(extra)
        self._permits: frozenset[str] | None = None
        self._read_at = 0.0
        self._lock = asyncio.Lock()

    async def _refresh(self) -> None:
        async with self._lock:
            if self._permits is not None and time.monotonic() - self._read_at < self._ttl_s:
                return
            try:
                meta: MetagraphView = await self._chain.metagraph(self._netuid)
            except ChainError as exc:
                log.warning("permit check uses stale data: %s", type(exc).__name__)
                return
            self._permits = frozenset(n.hotkey for n in meta.neurons if n.validator_permit)
            self._read_at = time.monotonic()

    async def allowed(self, hotkey: str) -> bool:
        """True if ``hotkey`` may call the public endpoint."""
        if hotkey in self._extra:
            return True
        await self._refresh()
        return self._permits is not None and hotkey in self._permits


def create_public_app(*, miner_hotkey: str, fleet: Fleet, bundles: Callable[[], list[AttestationBundle]] | None,
                      permits: PermitCache, nonce_timeout_s: float = 5.0, nonce_store: NonceStore | None = None,
                      max_concurrent: int = MAX_CONCURRENT_REQUESTS) -> FastAPI:
    """The public btauth API of the host (``bundles`` None: no ``GET /v1/bundles``)."""
    app = FastAPI(title="Spare miner host", docs_url=None, redoc_url=None, openapi_url=None,
                  max_body_size=MAX_BODY_BYTES)
    app.add_middleware(InFlightLimit, limit=max_concurrent)
    caller = btauth_dependency(miner_hotkey, allowed=permits.allowed, nonce_store=nonce_store)

    if bundles is not None:
        current_bundles = bundles

        @app.get(BUNDLES_PATH)
        async def get_bundles(hotkey: str = Depends(caller)) -> list[AttestationBundle]:
            log.debug("bundles requested by %s", hotkey)
            return current_bundles()

    @app.post(PUBLIC_NONCE_PATH)
    async def sign_nonce(req: NonceRequest, hotkey: str = Depends(caller)) -> NonceResponse:
        if req.validator_hotkey != hotkey:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "a nonce may only be bound to the caller's hotkey")
        answer = await fleet.answer_nonce(
            SignNonce(req_id="public", device_pub=req.device_pub, nonce=req.nonce, validator_hotkey=hotkey),
            nonce_timeout_s,
        )
        if answer.signature is None:
            code = _NONCE_ERROR_STATUS.get(answer.error or "", status.HTTP_503_SERVICE_UNAVAILABLE)
            raise HTTPException(code, answer.error or "not signed")
        return NonceResponse(device_pub=req.device_pub, nonce=req.nonce, signature=answer.signature)

    return app


def advertised_endpoint(public_listen: str, public_url: str | None) -> tuple[str, int] | None:
    """``(ip, port)`` to publish with ``serve_endpoint``: from ``public_url`` (``http://ip:port``) when set, else
    from ``public_listen``. None when the address is not a concrete IP (e.g. ``0.0.0.0`` without a URL)."""
    if public_url:
        parts = urlsplit(public_url)
        host, port = parts.hostname, parts.port
        if port is None:
            port = 443 if parts.scheme == "https" else 80
    else:
        host, port = split_listen(public_listen)
    try:
        address = ipaddress.ip_address(host or "")
    except ValueError:
        return None
    if address.is_unspecified:
        return None
    return str(address), port
