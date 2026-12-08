"""Relay fallback for validators (D8): ``GET /v1/relay/bundles`` and ``POST /v1/relay/nonce``.

Both routes need btauth with the owner hotkey as receiver; the caller must hold a validator permit on the
subnet (refreshed metagraph) or be listed in ``GatewayConfig.validator_hotkeys``. Bundles and nonce answers
are self-authenticating, so the gateway can only withhold them, never forge them.

``POST /v1/relay/nonce`` answers ``DEVICE_LOST`` (410) only when the phone's host is not connected when asked (or the
gateway is shutting down), ``DEVICE_REFUSED`` (502) when the phone was reached but refused or failed to sign, and
``ACTION_TIMEOUT`` (504) when no answer came in time or the host's socket went away after it had the nonce
(:class:`~spare.gateway.hub.HostDropped`: dropping the socket is no way out of a probe). Validators count a refusal
and a timeout as a failed probe and a lost phone as unreachable. A validator gets one relayed nonce per phone at a
time and at most :data:`~spare.protocol.hub.NONCES_PER_PROBE_INTERVAL` per probe interval; beyond that
``RATE_LIMITED`` (429), so one permit holder cannot flood a phone's host through the gateway.
"""

import logging
from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import APIRouter, Depends

from ..net.btauth import NonceStore, btauth_dependency
from ..net.ratelimit import TokenBucket
from ..protocol.attest import AttestationBundle, NonceRequest, NonceResponse
from ..protocol.hub import NONCES_PER_PROBE_INTERVAL
from ..protocol.renter import ErrorCode
from .errors import ApiError
from .hub import HostDropped, HostGone, Hub
from .registry import Registry

log = logging.getLogger(__name__)

MIN_NONCE_WAIT_S = 1.0


def relay_router(*, owner_hotkey: str, registry: Registry, hub: Hub, allowed: Callable[[str], Awaitable[bool]],
                 nonce_wait_s: float, probe_interval_s: float, nonce_store: NonceStore | None = None) -> APIRouter:
    """The relay routes. ``allowed(hotkey)`` decides who may call them."""
    router = APIRouter(prefix="/v1/relay", tags=["relay"])
    Caller = Annotated[str, Depends(btauth_dependency(owner_hotkey, allowed=allowed, nonce_store=nonce_store))]  # noqa: N806
    wait_s = max(MIN_NONCE_WAIT_S, nonce_wait_s)
    nonces = TokenBucket(NONCES_PER_PROBE_INTERVAL / probe_interval_s, NONCES_PER_PROBE_INTERVAL)
    relaying: set[tuple[str, str]] = set()  # (validator hotkey, device_pub) with a nonce on its way

    @router.get("/bundles", response_model=list[AttestationBundle])
    async def bundles(caller: Caller) -> list[AttestationBundle]:
        return registry.relay_bundles()

    @router.post("/nonce", response_model=NonceResponse)
    async def nonce(caller: Caller, request: NonceRequest) -> NonceResponse:
        if request.validator_hotkey != caller:
            raise ApiError(ErrorCode.FORBIDDEN, "validator_hotkey must be the signing hotkey")
        key = (caller, request.device_pub)
        if key in relaying or not nonces.allow(f"{caller}|{request.device_pub}"):
            raise ApiError(ErrorCode.RATE_LIMITED, "too many nonces for this phone, slow down")
        relaying.add(key)
        try:
            answer = await hub.request_nonce(request.device_pub, request.nonce, request.validator_hotkey, wait_s)
        except HostDropped:
            raise ApiError(ErrorCode.ACTION_TIMEOUT, "the phone's host dropped its socket without an answer") from None
        except HostGone:
            raise ApiError(ErrorCode.DEVICE_LOST, "the phone is not connected to the gateway") from None
        except TimeoutError:
            raise ApiError(ErrorCode.ACTION_TIMEOUT, "the phone did not answer in time") from None
        finally:
            relaying.discard(key)
        if answer.signature is None or answer.nonce != request.nonce:
            reason = (answer.error or "no signature")[:200]
            raise ApiError(ErrorCode.DEVICE_REFUSED, f"the phone did not sign: {reason}")
        return NonceResponse(device_pub=request.device_pub, nonce=request.nonce, signature=answer.signature)

    return router
