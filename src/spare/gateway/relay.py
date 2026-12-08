"""Relay fallback for validators (D8): ``GET /v1/relay/bundles`` and ``POST /v1/relay/nonce``.

Both routes need btauth with the owner hotkey as receiver; the caller must hold a validator permit on the
subnet (refreshed metagraph) or be listed in ``GatewayConfig.validator_hotkeys``. Bundles and nonce answers
are self-authenticating, so the gateway can only withhold them, never forge them.

``POST /v1/relay/nonce`` answers ``DEVICE_LOST`` (410) only when the phone's host is not connected (or drops the
socket before answering), ``DEVICE_REFUSED`` (502) when the phone was reached but refused or failed to sign, and
``ACTION_TIMEOUT`` (504) when no answer came in time. Validators count a refusal as a failed probe and a lost phone
as unreachable.
"""

import logging
from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import APIRouter, Depends

from ..net.btauth import NonceStore, btauth_dependency
from ..protocol.attest import AttestationBundle, NonceRequest, NonceResponse
from ..protocol.renter import ErrorCode
from .errors import ApiError
from .hub import HostGone, Hub
from .registry import Registry

log = logging.getLogger(__name__)

MIN_NONCE_WAIT_S = 1.0


def relay_router(*, owner_hotkey: str, registry: Registry, hub: Hub, allowed: Callable[[str], Awaitable[bool]],
                 nonce_wait_s: float, nonce_store: NonceStore | None = None) -> APIRouter:
    """The relay routes. ``allowed(hotkey)`` decides who may call them."""
    router = APIRouter(prefix="/v1/relay", tags=["relay"])
    Caller = Annotated[str, Depends(btauth_dependency(owner_hotkey, allowed=allowed, nonce_store=nonce_store))]  # noqa: N806
    wait_s = max(MIN_NONCE_WAIT_S, nonce_wait_s)

    @router.get("/bundles", response_model=list[AttestationBundle])
    async def bundles(caller: Caller) -> list[AttestationBundle]:
        return registry.relay_bundles()

    @router.post("/nonce", response_model=NonceResponse)
    async def nonce(caller: Caller, request: NonceRequest) -> NonceResponse:
        if request.validator_hotkey != caller:
            raise ApiError(ErrorCode.FORBIDDEN, "validator_hotkey must be the signing hotkey")
        try:
            answer = await hub.request_nonce(request.device_pub, request.nonce, request.validator_hotkey, wait_s)
        except HostGone:
            raise ApiError(ErrorCode.DEVICE_LOST, "the phone is not connected to the gateway") from None
        except TimeoutError:
            raise ApiError(ErrorCode.ACTION_TIMEOUT, "the phone did not answer in time") from None
        if answer.signature is None or answer.nonce != request.nonce:
            reason = (answer.error or "no signature")[:200]
            raise ApiError(ErrorCode.DEVICE_REFUSED, f"the phone did not sign: {reason}")
        return NonceResponse(device_pub=request.device_pub, nonce=request.nonce, signature=answer.signature)

    return router
