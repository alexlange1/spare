"""The validator side of the probe link ``WS /v1/probe`` (D8, :mod:`spare.protocol.hub`).

Miner hosts dial in with btauth on the upgrade (receiver = this validator's hotkey); only hotkeys registered on
the subnet are accepted. The validator greets with :class:`ProbeWelcome`, then receives ``Hello``,
``DeviceUpdate``, ``DeviceGone``, ``BundlePush``, ``NonceSigned`` and ``Pong``, and sends ``SignNonce`` and
``Ping``.

Rules enforced on every socket (a violation closes it with 1008 and is logged as a host fault):

* the first message is ``Hello`` and ``Hello.miner_hotkey`` is the btauth signer;
* every announcement and bundle names that hotkey and a ``device_pub`` announced on this socket;
* a ``device_pub`` live on another miner's socket cannot be announced here;
* only host-to-validator message types are accepted, text frames only.

A new socket from the same hotkey replaces the old one (host reconnects).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from pydantic import TypeAdapter, ValidationError

from ..net.btauth import WS_POLICY_VIOLATION, AsyncAllowed, NonceStore, authenticate_websocket
from ..obs import METRICS
from ..protocol.attest import AttestationBundle
from ..protocol.common import b64d
from ..protocol.devices import DeviceAnnouncement
from ..protocol.hub import (
    PROBE_PATH,
    BundlePush,
    DeviceGone,
    DeviceUpdate,
    Hello,
    HostMessage,
    NonceSigned,
    Ping,
    Pong,
    ProbeWelcome,
    SignNonce,
)

logger = logging.getLogger(__name__)

_HOST_MESSAGE = TypeAdapter(HostMessage)
_PROBE_TYPES = (Hello, DeviceUpdate, DeviceGone, BundlePush, NonceSigned, Pong)
MAX_MESSAGE_BYTES = 4 * 1024 * 1024
HELLO_TIMEOUT_S = 10.0

LINKS = METRICS.gauge("spare_validator_probe_links", "Miner hosts connected on the probe link.")
VIOLATIONS = METRICS.counter("spare_validator_probe_violations_total", "Probe-link sockets closed for a rule "
                             "violation.", ("reason",))

BundleHandler = Callable[[AttestationBundle, DeviceAnnouncement | None, str], Awaitable[None]]
AnnounceHandler = Callable[[str, DeviceAnnouncement], Awaitable[None]]
GoneHandler = Callable[[str, str], Awaitable[None]]


class ProbeViolation(Exception):
    """A host broke a probe-link rule; the socket is closed."""


@dataclass(frozen=True)
class NonceAnswer:
    """A host's answer to ``SignNonce``: the phone's signature, or the error the host reported."""

    signature: bytes | None
    error: str | None


@dataclass
class _Link:
    hotkey: str
    websocket: WebSocket
    devices: dict[str, DeviceAnnouncement] = field(default_factory=dict)
    pending: dict[str, tuple[str, str, asyncio.Future[NonceSigned]]] = field(default_factory=dict)
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    closed: bool = False

    async def send(self, message: ProbeWelcome | SignNonce | Ping) -> None:
        async with self.send_lock:
            await self.websocket.send_text(message.model_dump_json())


class ProbeHub:
    """Live probe links by miner hotkey and by announced device."""

    def __init__(self, *, validator_hotkey: str, netuid: int, on_bundle: BundleHandler,
                 on_announce: AnnounceHandler, on_gone: GoneHandler, ping_s: float) -> None:
        self._validator_hotkey = validator_hotkey
        self._netuid = netuid
        self._on_bundle = on_bundle
        self._on_announce = on_announce
        self._on_gone = on_gone
        self._ping_s = ping_s
        self._links: dict[str, _Link] = {}
        self._device_owner: dict[str, str] = {}

    # ------------------------------------------------------------------ queries

    def connected_miners(self) -> list[str]:
        return sorted(self._links)

    def has_device(self, device_pub: str) -> bool:
        return device_pub in self._device_owner

    def announcement(self, device_pub: str) -> DeviceAnnouncement | None:
        hotkey = self._device_owner.get(device_pub)
        link = self._links.get(hotkey) if hotkey else None
        return link.devices.get(device_pub) if link else None

    async def sign_nonce(self, device_pub: str, nonce: str, timeout_s: float) -> NonceAnswer | None:
        """Ask the host serving ``device_pub`` to have the phone sign ``nonce``.

        Returns None when no live link serves the device, a :class:`NonceAnswer` otherwise.

        Raises:
            TimeoutError: the host did not answer within ``timeout_s``.
        """
        hotkey = self._device_owner.get(device_pub)
        link = self._links.get(hotkey) if hotkey else None
        if link is None or link.closed:
            return None
        req_id = secrets.token_hex(8)
        future: asyncio.Future[NonceSigned] = asyncio.get_running_loop().create_future()
        link.pending[req_id] = (device_pub, nonce, future)
        try:
            await link.send(SignNonce(req_id=req_id, device_pub=device_pub, nonce=nonce,
                                      validator_hotkey=self._validator_hotkey))
            async with asyncio.timeout(timeout_s):
                answer = await future
        except (WebSocketDisconnect, RuntimeError, ConnectionError) as exc:
            logger.info("probe link failed during a nonce: %s", type(exc).__name__,
                        extra={"miner_hotkey": link.hotkey})
            return None
        finally:
            link.pending.pop(req_id, None)
        if answer.signature is None:
            return NonceAnswer(signature=None, error=answer.error or "no signature")
        try:
            return NonceAnswer(signature=b64d(answer.signature), error=None)
        except ValueError:
            return NonceAnswer(signature=None, error="signature is not base64")

    # ------------------------------------------------------------------ serving

    async def serve(self, websocket: WebSocket, hotkey: str) -> None:
        """Run one accepted, authenticated probe link until it closes."""
        link = _Link(hotkey=hotkey, websocket=websocket)
        try:
            await link.send(ProbeWelcome(validator_hotkey=self._validator_hotkey, netuid=self._netuid,
                                         server_time_ms=int(time.time() * 1000)))
            async with asyncio.timeout(HELLO_TIMEOUT_S):
                first = await self._receive(link)
            if not isinstance(first, Hello):
                raise ProbeViolation("first message must be hello")
            await self._attach(link, first)
            async with asyncio.TaskGroup() as group:
                pinger = group.create_task(self._ping(link), name=f"probe-ping-{hotkey[:8]}")
                try:
                    while True:
                        await self._dispatch(link, await self._receive(link))
                finally:
                    pinger.cancel()
        except* WebSocketDisconnect:
            logger.info("probe link closed by host", extra={"event": "probe_link_closed", "miner_hotkey": hotkey})
        except* ProbeViolation as group:
            reason = str(group.exceptions[0])[:120]
            VIOLATIONS.inc(reason=reason.split(":")[0])
            logger.warning("probe link violation: %s", reason, extra={"event": "probe_violation",
                                                                       "miner_hotkey": hotkey, "reason": reason})
            with contextlib.suppress(Exception):
                await websocket.close(code=WS_POLICY_VIOLATION, reason=reason)
        except* TimeoutError:
            logger.info("probe link sent no hello in time", extra={"event": "probe_no_hello", "miner_hotkey": hotkey})
            with contextlib.suppress(Exception):
                await websocket.close(code=WS_POLICY_VIOLATION, reason="no hello")
        finally:
            await self._detach(link)

    async def close_all(self) -> None:
        """Close every link (shutdown)."""
        for link in list(self._links.values()):
            with contextlib.suppress(Exception):
                await link.websocket.close(code=1001, reason="validator shutting down")

    async def _receive(self, link: _Link) -> Hello | DeviceUpdate | DeviceGone | BundlePush | NonceSigned | Pong:
        message = await link.websocket.receive()
        if message["type"] == "websocket.disconnect":
            raise WebSocketDisconnect(message.get("code", 1000))
        text = message.get("text")
        if text is None:
            raise ProbeViolation("binary frames are not allowed on the probe link")
        if len(text) > MAX_MESSAGE_BYTES:
            raise ProbeViolation("message too large")
        try:
            parsed = _HOST_MESSAGE.validate_json(text)
        except ValidationError as exc:
            raise ProbeViolation(f"bad message: {exc.errors()[0]['msg']}") from None
        if not isinstance(parsed, _PROBE_TYPES):
            raise ProbeViolation(f"message type {parsed.type} is not allowed on the probe link")
        return parsed

    async def _attach(self, link: _Link, hello: Hello) -> None:
        if hello.miner_hotkey != link.hotkey:
            raise ProbeViolation("hello names another miner hotkey")
        old = self._links.get(link.hotkey)
        if old is not None and old is not link:
            await self._detach(old)
            with contextlib.suppress(Exception):
                await old.websocket.close(code=1000, reason="replaced by a newer probe link")
        self._links[link.hotkey] = link
        LINKS.set(len(self._links))
        for announcement in hello.devices:
            await self._announce(link, announcement)
        logger.info("probe link up with %d device(s)", len(hello.devices),
                    extra={"event": "probe_link_up", "miner_hotkey": link.hotkey})

    async def _detach(self, link: _Link) -> None:
        if link.closed:
            return
        link.closed = True
        for _, _, future in link.pending.values():
            if not future.done():
                future.set_exception(ConnectionError("probe link closed"))
        link.pending.clear()
        for device_pub in list(link.devices):
            if self._device_owner.get(device_pub) == link.hotkey:
                del self._device_owner[device_pub]
        if self._links.get(link.hotkey) is link:
            del self._links[link.hotkey]
        LINKS.set(len(self._links))

    async def _announce(self, link: _Link, announcement: DeviceAnnouncement) -> None:
        owner = self._device_owner.get(announcement.device_pub)
        if owner is not None and owner != link.hotkey:
            raise ProbeViolation("device is live on another miner's probe link")
        link.devices[announcement.device_pub] = announcement
        self._device_owner[announcement.device_pub] = link.hotkey
        await self._on_announce(link.hotkey, announcement)

    async def _dispatch(self, link: _Link,
                        message: Hello | DeviceUpdate | DeviceGone | BundlePush | NonceSigned | Pong) -> None:
        match message:
            case DeviceUpdate(device=announcement):
                await self._announce(link, announcement)
            case DeviceGone(device_pub=device_pub):
                if link.devices.pop(device_pub, None) is not None:
                    self._device_owner.pop(device_pub, None)
                    await self._on_gone(link.hotkey, device_pub)
            case BundlePush(bundle=bundle):
                if bundle.miner_hotkey != link.hotkey:
                    raise ProbeViolation("bundle names another miner hotkey")
                if bundle.device_pub not in link.devices:
                    raise ProbeViolation("bundle for a device not announced on this socket")
                await self._on_bundle(bundle, link.devices[bundle.device_pub], "probe")
            case NonceSigned():
                self._resolve(link, message)
            case Hello():
                raise ProbeViolation("hello sent twice")
            case Pong():
                return

    @staticmethod
    def _resolve(link: _Link, answer: NonceSigned) -> None:
        pending = link.pending.get(answer.req_id)
        if pending is None:
            logger.debug("late or unknown nonce answer", extra={"miner_hotkey": link.hotkey})
            return
        device_pub, nonce, future = pending
        if answer.device_pub != device_pub or answer.nonce != nonce:
            raise ProbeViolation("nonce answer does not match its request")
        if not future.done():
            future.set_result(answer)

    async def _ping(self, link: _Link) -> None:
        while True:
            await asyncio.sleep(self._ping_s)
            try:
                await link.send(Ping(t_ms=int(time.time() * 1000)))
            except (WebSocketDisconnect, RuntimeError, ConnectionError):
                return


def probe_router(hub: ProbeHub, *, self_hotkey: str, allowed: AsyncAllowed,
                 nonce_store: NonceStore | None = None) -> APIRouter:
    """The ``WS /v1/probe`` route: btauth on the upgrade (registered miners only), then :meth:`ProbeHub.serve`."""
    router = APIRouter()

    @router.websocket(PROBE_PATH)
    async def probe(websocket: WebSocket) -> None:
        caller = await authenticate_websocket(websocket, self_hotkey_ss58=self_hotkey, allowed=allowed,
                                              nonce_store=nonce_store)
        if caller is None:
            return
        await websocket.accept()
        await hub.serve(websocket, caller)

    return router
