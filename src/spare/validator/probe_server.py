"""The validator side of the probe link ``WS /v1/probe`` (D8, :mod:`spare.protocol.hub`).

Miner hosts dial in with btauth on the upgrade (receiver = this validator's hotkey); only hotkeys registered on
the subnet are accepted. The validator greets with :class:`ProbeWelcome`, signed by its hotkey over the miner
hotkey, the btauth nonce of the upgrade request and its clock (:func:`~spare.protocol.hub.probe_welcome_preimage`),
so the host knows it talks to this validator before it sends anything. It then receives ``Hello``,
``DeviceUpdate``, ``DeviceGone``, ``BundlePush``, ``NonceSigned`` and ``Pong``, and sends ``SignNonce`` and
``Ping``.

Rules enforced on every socket (a violation closes it with 1008 and is logged as a host fault):

* the first message is ``Hello`` and ``Hello.miner_hotkey`` is the btauth signer;
* every announcement and bundle names that hotkey and a ``device_pub`` announced on this socket, and at most
  ``MAX_DEVICES_PER_HOST`` are announced at once;
* ``Hello``, ``DeviceUpdate`` and ``BundlePush`` stay within their size caps (:mod:`spare.protocol.hub`);
* only host-to-validator message types are accepted, text frames only.

A link **owns** a ``device_pub`` only if its announcement proves it (the announce handler checks the identity chain
for the link's hotkey, :func:`~spare.attestation.bundle.proves_ownership`). An announcement that proves nothing is
logged and kept for that link alone (its bundles are still taken and rejected); it never blocks or redirects the
owner, and it never closes the socket. Nonces go to the link of the hotkey whose verified bundle the probe tests,
and only if that link owns the phone. A new socket from the same hotkey replaces the old one (host reconnects); the
replaced link stops working through its ``Hello`` and its messages and owns nothing, so reconnecting never stacks
identity checks.
Bundle handling never closes a socket on an internal error: the bundle is dropped and logged.

A nonce is sent within the probe timeout, so a host that stops reading cannot hold a probe. A link the host closes or
replaces while a nonce is pending answers that nonce without a signature (a failed probe, lead decision K.2): closing
the link is no way out of a probe the phone would fail. Only links this validator closes itself (shutdown) leave
their pending nonces unanswered.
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

from ..chain.keys import KeyBundle
from ..crypto import sr25519
from ..net.btauth import NONCE_HEADER, WS_POLICY_VIOLATION, AsyncAllowed, NonceStore, authenticate_websocket
from ..obs import METRICS
from ..protocol.attest import AttestationBundle
from ..protocol.common import b64d
from ..protocol.devices import DeviceAnnouncement
from ..protocol.hub import (
    MAX_BUNDLE_PUSH_BYTES,
    MAX_DEVICE_UPDATE_BYTES,
    MAX_DEVICES_PER_HOST,
    MAX_HELLO_BYTES,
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
    probe_welcome_preimage,
)

logger = logging.getLogger(__name__)

_HOST_MESSAGE = TypeAdapter(HostMessage)
_PROBE_TYPES = (Hello, DeviceUpdate, DeviceGone, BundlePush, NonceSigned, Pong)
_MAX_BYTES: dict[type, int] = {DeviceUpdate: MAX_DEVICE_UPDATE_BYTES, BundlePush: MAX_BUNDLE_PUSH_BYTES}
MAX_MESSAGE_BYTES = MAX_HELLO_BYTES
HELLO_TIMEOUT_S = 10.0
LINK_CLOSED = "link closed during the nonce"  # the error of a nonce whose link the host closed or replaced

LINKS = METRICS.gauge("spare_validator_probe_links", "Miner hosts connected on the probe link.")
VIOLATIONS = METRICS.counter("spare_validator_probe_violations_total", "Probe-link sockets closed for a rule "
                             "violation.", ("reason",))
UNPROVEN = METRICS.counter("spare_validator_unproven_announcements_total",
                           "Announcements whose identity chain does not prove their device_pub.")

BundleHandler = Callable[[AttestationBundle, DeviceAnnouncement | None, str], Awaitable[None]]
AnnounceHandler = Callable[[str, DeviceAnnouncement], Awaitable[bool]]  # True: the announcement proves ownership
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
    devices: dict[str, DeviceAnnouncement] = field(default_factory=dict)  # announced here (proven or not)
    owned: set[str] = field(default_factory=set)  # announced here with a proof of ownership
    # req_id -> (device_pub, nonce, answer); an answer of None means the link closed while the nonce was pending
    pending: dict[str, tuple[str, str, asyncio.Future[NonceSigned | None]]] = field(default_factory=dict)
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    closed: bool = False

    async def send(self, message: ProbeWelcome | SignNonce | Ping) -> None:
        async with self.send_lock:
            await self.websocket.send_text(message.model_dump_json())


class ProbeHub:
    """Live probe links by miner hotkey, with the phones each one owns."""

    def __init__(self, *, signer: KeyBundle, netuid: int, on_bundle: BundleHandler,
                 on_announce: AnnounceHandler, on_gone: GoneHandler, ping_s: float) -> None:
        self._signer = signer
        self._validator_hotkey = signer.hotkey_ss58
        self._netuid = netuid
        self._on_bundle = on_bundle
        self._on_announce = on_announce
        self._on_gone = on_gone
        self._ping_s = ping_s
        self._links: dict[str, _Link] = {}
        self._closing = False  # this validator is shutting down: it closes the links itself

    # ------------------------------------------------------------------ queries

    def connected_miners(self) -> list[str]:
        return sorted(self._links)

    def has_device(self, device_pub: str) -> bool:
        """True if a live link owns ``device_pub``."""
        return any(device_pub in link.owned for link in self._links.values())

    async def sign_nonce(self, device_pub: str, nonce: str, timeout_s: float, *,
                         miner_hotkey: str) -> NonceAnswer | None:
        """Ask ``miner_hotkey``'s host to have its phone ``device_pub`` sign ``nonce``, all within ``timeout_s``
        (sending included).

        Returns None when the nonce did not reach a phone: that hotkey has no live link, its link does not own the
        device, the send failed, or this validator closed the link (shutdown). A link the host closes or replaces
        while the nonce is pending gives an answer without a signature (:data:`LINK_CLOSED`); otherwise the host's
        :class:`NonceAnswer`.

        Raises:
            TimeoutError: the host did not answer within ``timeout_s``.
        """
        link = self._links.get(miner_hotkey)
        if link is None or link.closed or device_pub not in link.owned:
            return None
        req_id = secrets.token_hex(8)
        future: asyncio.Future[NonceSigned | None] = asyncio.get_running_loop().create_future()
        link.pending[req_id] = (device_pub, nonce, future)
        try:
            async with asyncio.timeout(timeout_s):
                try:
                    await link.send(SignNonce(req_id=req_id, device_pub=device_pub, nonce=nonce,
                                              validator_hotkey=self._validator_hotkey))
                except (WebSocketDisconnect, RuntimeError, ConnectionError) as exc:
                    logger.info("probe link failed during a nonce: %s", type(exc).__name__,
                                extra={"miner_hotkey": link.hotkey})
                    return None
                answer = await future
        finally:
            link.pending.pop(req_id, None)
        if answer is None:
            if self._closing:
                return None
            logger.info("probe link closed during a nonce", extra={"event": "probe_link_closed_on_nonce",
                                                                    "miner_hotkey": link.hotkey,
                                                                    "device_pub": device_pub})
            return NonceAnswer(signature=None, error=LINK_CLOSED)
        if answer.signature is None:
            return NonceAnswer(signature=None, error=answer.error or "no signature")
        try:
            return NonceAnswer(signature=b64d(answer.signature), error=None)
        except ValueError:
            return NonceAnswer(signature=None, error="signature is not base64")

    # ------------------------------------------------------------------ serving

    def welcome(self, miner_hotkey: str, btauth_nonce: str) -> ProbeWelcome:
        """The signed greeting for the link ``miner_hotkey`` opened with the btauth nonce ``btauth_nonce``."""
        now_ms = int(time.time() * 1000)
        signature = sr25519.sign(self._signer.hotkey, probe_welcome_preimage(miner_hotkey, btauth_nonce, now_ms))
        return ProbeWelcome(validator_hotkey=self._validator_hotkey, netuid=self._netuid, server_time_ms=now_ms,
                            signature=signature)

    async def serve(self, websocket: WebSocket, hotkey: str, btauth_nonce: str) -> None:
        """Run one accepted, authenticated probe link until it closes."""
        link = _Link(hotkey=hotkey, websocket=websocket)
        try:
            await link.send(self.welcome(hotkey, btauth_nonce))
            async with asyncio.timeout(HELLO_TIMEOUT_S):
                first = await self._receive(link)
            if not isinstance(first, Hello):
                raise ProbeViolation("first message must be hello")
            await self._attach(link, first)
            if link.closed:  # replaced while its Hello was checked
                return
            async with asyncio.TaskGroup() as group:
                pinger = group.create_task(self._ping(link), name=f"probe-ping-{hotkey[:8]}")
                try:
                    while not link.closed:  # a replaced link handles nothing more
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

    def begin_shutdown(self) -> None:
        """This validator is stopping: the links that close from now on are closed by it, so their pending nonces
        reached no phone (unreachable, never a failed probe)."""
        self._closing = True

    async def close_all(self) -> None:
        """Close every link (shutdown)."""
        self.begin_shutdown()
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
        if len(text) > _MAX_BYTES.get(type(parsed), MAX_MESSAGE_BYTES):
            raise ProbeViolation(f"{parsed.type} too large")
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
            if link.closed:  # replaced by a newer link of this hotkey: the newer Hello counts, this one stops
                return
            await self._announce(link, announcement)
        logger.info("probe link up with %d device(s)", len(hello.devices),
                    extra={"event": "probe_link_up", "miner_hotkey": link.hotkey})

    async def _detach(self, link: _Link) -> None:
        if link.closed:
            return
        link.closed = True
        for _, _, future in link.pending.values():
            if not future.done():
                future.set_result(None)  # closed while pending: see sign_nonce
        link.pending.clear()
        if self._links.get(link.hotkey) is link:
            del self._links[link.hotkey]
        LINKS.set(len(self._links))

    async def _announce(self, link: _Link, announcement: DeviceAnnouncement) -> None:
        pub = announcement.device_pub
        if pub not in link.devices and len(link.devices) >= MAX_DEVICES_PER_HOST:
            raise ProbeViolation(f"more than {MAX_DEVICES_PER_HOST} devices on one link")
        link.devices[pub] = announcement
        try:
            proven = await self._on_announce(link.hotkey, announcement)
        except Exception:  # never let a handler defect close the link
            logger.exception("announcement failed", extra={"miner_hotkey": link.hotkey, "device_pub": pub})
            proven = False
        if link.closed:  # closed or replaced during the check: a dead link owns nothing
            return
        if proven:
            link.owned.add(pub)
            return
        link.owned.discard(pub)
        UNPROVEN.inc()
        logger.warning("host fault: announcement does not prove its device_pub", extra={
            "event": "host_fault", "miner_hotkey": link.hotkey, "device_pub": pub,
            "reason": "unproven_announcement"})

    async def _dispatch(self, link: _Link,
                        message: Hello | DeviceUpdate | DeviceGone | BundlePush | NonceSigned | Pong) -> None:
        match message:
            case DeviceUpdate(device=announcement):
                await self._announce(link, announcement)
            case DeviceGone(device_pub=device_pub):
                if link.devices.pop(device_pub, None) is not None:
                    link.owned.discard(device_pub)
                    await self._on_gone(link.hotkey, device_pub)
            case BundlePush(bundle=bundle):
                if bundle.miner_hotkey != link.hotkey:
                    raise ProbeViolation("bundle names another miner hotkey")
                if bundle.device_pub not in link.devices:
                    raise ProbeViolation("bundle for a device not announced on this socket")
                try:
                    await self._on_bundle(bundle, link.devices[bundle.device_pub], "probe")
                except Exception:  # the bundle is dropped; the link and its other phones stay up
                    logger.exception("bundle handling failed", extra={"miner_hotkey": link.hotkey,
                                                                      "device_pub": bundle.device_pub})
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
        await hub.serve(websocket, caller, websocket.headers[NONCE_HEADER])  # btauth verified the nonce header

    return router
