"""``WS /v1/hub``: miner hosts dial in (D8, :mod:`spare.protocol.hub`).

Handshake: btauth on the upgrade request with the owner hotkey as receiver; the caller must be a registered
neuron of the subnet (periodically refreshed metagraph). The first message must be ``Hello`` naming the
btauth signer. A new socket of the same miner hotkey replaces the old one. The gateway announces the phones
in ``Hello``, reconciles open leases (see :class:`LeaseEvents.on_hello`), answers ``Welcome`` and then repeats
what the host may have missed for the leases it keeps (:class:`LeaseEvents.after_welcome`). Nothing reaches a host
before its ``Welcome``: other messages for it wait (at most :data:`HELLO_TIMEOUT_S`). A socket that is replaced or
closes while its ``Hello`` is announced stops there: it binds no further phone, reconciles nothing and gets no
``Welcome``.

Rules enforced on every message (a violation closes the socket with 1008 and is counted as a host fault under a
fixed reason code, :attr:`HubViolation.code`; the detail is only logged):

* every announcement, bundle and receipt names the socket's miner hotkey;
* every ``device_pub`` was announced on this socket, and at most ``MAX_DEVICES_PER_HOST`` are announced at once;
* ``Hello`` stays within ``MAX_HELLO_BYTES`` and every later message within ``MAX_HOST_MESSAGE_BYTES`` before it is
  parsed; ``DeviceUpdate`` and ``BundlePush`` stay within their own caps (:mod:`spare.protocol.hub`);
* ``LeaseReady``, ``LeaseFailed``, ``ReceiptPush``, ``LeaseEnded`` and ``ActionDone`` refer to leases the
  gateway gave to this miner hotkey.

An announcement that does not prove its ``device_pub`` (:class:`~spare.gateway.registry.Registry`) is logged as a
host fault and otherwise ignored: it never closes a socket, so a squatter cannot lock the real owner out. Nonce
relays go only to the socket that proved the phone, and a ``DeviceGone`` touches the phone and its leases only if
the phone is on the socket that sends it (else host fault ``foreign_device_gone``).

Requests that expect an answer (actions, nonce relays) carry a ``req_id`` and are correlated with futures
per connection; a socket that goes away fails them with :class:`HostDropped` (the host had the request), or with
plain :class:`HostGone` when the gateway itself is shutting down. Their send counts against their own wait.
Binary frames are decoded only to read the lease id and handed to the stream fan-out (frames of a lease that is not
live are dropped).

``LeaseReady``, ``ReceiptPush`` and ``LeaseEnded`` come from the host's outbox: each is answered with
:class:`~spare.protocol.hub.Ack` of its ``outbox_id`` once the lease service has handled it (its database
transaction committed; duplicates and ignored messages are acknowledged too). A message whose handling fails is
not acknowledged: the socket closes and the host replays it after reconnecting.

A host that stops reading must not hold anything up. A send it does not take within :data:`HOST_SEND_TIMEOUT_S`
(host fault ``send_timeout``), or :data:`PONG_TIMEOUT_PINGS` pings without a ``Pong`` (``no_pong``), drop its socket
at once: the transport is aborted (a close would wait for a send buffer that never drains, see
:class:`AbortableWebSockets`) and the socket is detached, so its phones go offline. Pings go to every host at once,
and every close is bounded by :data:`CLOSE_TIMEOUT_S`.
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import logging
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Protocol

from fastapi import WebSocket, WebSocketDisconnect
from pydantic import TypeAdapter, ValidationError
from starlette.types import ASGIApp, Receive, Scope, Send

from ..config import Settings
from ..net.btauth import NonceStore, authenticate_websocket
from ..obs import METRICS
from ..protocol.common import WireModel
from ..protocol.devices import DeviceAnnouncement
from ..protocol.hub import (
    MAX_BUNDLE_PUSH_BYTES,
    MAX_DEVICE_UPDATE_BYTES,
    MAX_DEVICES_PER_HOST,
    MAX_HELLO_BYTES,
    MAX_HOST_MESSAGE_BYTES,
    Ack,
    ActionCommand,
    ActionDone,
    BundlePush,
    DeviceGone,
    DeviceUpdate,
    Hello,
    HostMessage,
    LeaseEnded,
    LeaseFailed,
    LeaseReady,
    NonceSigned,
    Ping,
    Pong,
    ReceiptPush,
    SignNonce,
    Welcome,
    decode_frame,
)
from ..protocol.leases import Action, ActionResult
from .registry import Registry
from .util import Clock

log = logging.getLogger(__name__)

HELLO_TIMEOUT_S = 10.0
HOST_SEND_TIMEOUT_S = 10.0  # a message the host does not take within this time: it stopped reading
CLOSE_TIMEOUT_S = 2.0  # a close that does not finish within this time aborts the socket
PONG_TIMEOUT_PINGS = 3  # ping intervals without a Pong before a host socket is dropped
ABORT_SCOPE_KEY = "spare.abort"
WS_POLICY_VIOLATION = 1008
WS_REPLACED = 4000
WS_SHUTDOWN = 1012

_HOST_MESSAGE = TypeAdapter(HostMessage)
_MAX_BYTES: dict[type[WireModel], int] = {DeviceUpdate: MAX_DEVICE_UPDATE_BYTES, BundlePush: MAX_BUNDLE_PUSH_BYTES}
HOST_FAULTS = METRICS.counter("spare_gateway_host_faults_total", "Hub protocol violations by hosts.", ("reason",))
HOSTS_CONNECTED = METRICS.gauge("spare_gateway_hosts_connected", "Connected miner host sockets.")


class HubViolation(Exception):
    """A host broke a hub rule; the socket is closed. ``code`` is a fixed label (the metric's reason), the message
    the detail for the log."""

    def __init__(self, code: str, detail: str | None = None) -> None:
        super().__init__(detail or code.replace("_", " "))
        self.code = code


class HostGone(Exception):
    """The host socket closed (or is not connected) before an answer arrived."""


class HostDropped(HostGone):
    """The host had the request and its socket went away before the answer: it closed or replaced the socket, or was
    dropped for a rule it broke or for not reading. Never raised once the gateway is shutting down."""


class AbortableWebSockets:
    """ASGI middleware: puts the server's ``abort`` of each WebSocket connection into its scope
    (:data:`ABORT_SCOPE_KEY`). uvicorn hands the app its connection's bound ``send``, whose owner holds the transport.

    A socket whose peer stopped reading can only be ended by aborting it: a close waits for the send buffer to drain,
    which never happens, and so does the server's own keepalive close. Without such a server the hub still detaches
    the socket, and it is torn down when its peer goes."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "websocket":
            connection = getattr(send, "__self__", None)  # uvicorn's protocol object for this connection
            abort = getattr(getattr(connection, "transport", None), "abort", None)
            if callable(abort):
                scope[ABORT_SCOPE_KEY] = abort
        await self.app(scope, receive, send)


async def close_socket(ws: WebSocket, abort: Callable[[], None] | None, *, code: int, reason: str) -> None:
    """Close ``ws`` within :data:`CLOSE_TIMEOUT_S`, else abort its transport (its peer stopped reading)."""
    try:
        async with asyncio.timeout(CLOSE_TIMEOUT_S):
            await ws.close(code=code, reason=reason)
    except TimeoutError:
        if abort is not None:
            abort()
    except (WebSocketDisconnect, RuntimeError, OSError):
        pass  # closed already


@dataclass(eq=False)
class HostConnection:
    """One connected miner host socket."""

    conn_id: int
    miner_hotkey: str
    ws: WebSocket
    hello: Hello
    abort_transport: Callable[[], None] | None = None  # the server's abort (AbortableWebSockets), if it has one
    devices: set[str] = field(default_factory=set)
    pending: dict[str, asyncio.Future[WireModel]] = field(default_factory=dict)
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    welcomed: asyncio.Event = field(default_factory=asyncio.Event)  # Welcome went out (or the socket closed)
    last_pong_ms: int = 0  # the newest sign of life: Welcome, then any message of the host (a Pong among them)
    waiting_since_ms: int | None = None  # set while the read loop waits for the host's next message
    closed: bool = False
    detached: bool = False

    async def send(self, message: WireModel, *, timeout_s: float | None = None) -> None:
        """Send one JSON message. Any message but ``Welcome`` waits until ``Welcome`` went out. A message the host
        does not take within ``timeout_s`` (default :data:`HOST_SEND_TIMEOUT_S`) aborts the socket.

        Raises:
            HostGone: the socket is closed, fails or was aborted, or ``Welcome`` did not go out in time.
        """
        if not isinstance(message, Welcome):
            await self._wait_welcomed()
        if self.closed:
            raise HostGone("host socket closed")
        try:
            async with asyncio.timeout(HOST_SEND_TIMEOUT_S if timeout_s is None else timeout_s):
                async with self.send_lock:
                    await self.ws.send_text(message.model_dump_json())
        except TimeoutError:
            if not self.closed:  # counted once, whatever else was waiting to send
                host_fault(self.miner_hotkey, "send_timeout", "the host takes no data, dropping its socket")
            self.abort()
            raise HostGone("host stopped reading its socket") from None
        except (WebSocketDisconnect, RuntimeError, OSError) as exc:
            self.mark_closed()
            raise HostGone("host socket closed") from exc

    async def _wait_welcomed(self) -> None:
        if self.welcomed.is_set():
            return
        try:
            async with asyncio.timeout(HELLO_TIMEOUT_S):
                await self.welcomed.wait()
        except TimeoutError:
            raise HostGone("host socket was not welcomed in time") from None

    def welcome(self, now_ms: int) -> None:
        """``Welcome`` went out: the messages that waited for it may follow, and the Pong clock starts."""
        self.last_pong_ms = now_ms
        self.welcomed.set()

    def silent_since(self, before_ms: int) -> bool:
        """Whether the host sent nothing since ``before_ms`` although the gateway was waiting for it all that time.
        Time the read loop spent handling the host's earlier messages (bundle checks, announcements) does not count:
        a Pong that sits unread behind them is not the host's silence."""
        waiting = self.waiting_since_ms
        return waiting is not None and max(self.last_pong_ms, waiting) < before_ms

    def mark_closed(self) -> None:
        """No more sends: sends waiting for ``Welcome`` fail."""
        self.closed = True
        self.welcomed.set()

    def abort(self) -> None:
        """Drop the socket at once, without waiting for its send buffer to drain: the server reports the disconnect,
        so the read loop ends and the socket is detached."""
        self.mark_closed()
        if self.abort_transport is not None:
            self.abort_transport()

    async def close(self, code: int, reason: str) -> None:
        self.mark_closed()
        await close_socket(self.ws, self.abort_transport, code=code, reason=reason)

    def expect(self, req_id: str) -> asyncio.Future[WireModel]:
        future: asyncio.Future[WireModel] = asyncio.get_running_loop().create_future()
        self.pending[req_id] = future
        return future

    def fail_pending(self, *, shutting_down: bool) -> None:
        """Fail the requests still waiting for an answer: :class:`HostDropped`, or plain :class:`HostGone` when the
        gateway's own shutdown closed the socket."""
        gone = HostGone if shutting_down else HostDropped
        for future in self.pending.values():
            if not future.done():
                future.set_exception(gone("host socket closed"))
        self.pending.clear()


class LeaseEvents(Protocol):
    """What the hub reports to the lease service, and the gateway's shutdown flag it reads there."""

    @property
    def shutting_down(self) -> bool:
        """The gateway is stopping: sockets that close from now on are not the hosts' doing."""
        ...

    async def lease_owner(self, lease_id: str) -> str | None:
        """Miner hotkey of the lease, or None if the gateway does not know it."""
        ...

    def live_owner(self, lease_id: str) -> str | None:
        """Miner hotkey of a lease that is open right now, or None (no database read)."""
        ...

    async def on_hello(self, conn: HostConnection, hello: Hello) -> list[str]:
        """Reconcile after (re)connect; returns the lease ids that stay open (``Welcome.open_leases``)."""
        ...

    async def after_welcome(self, conn: HostConnection, kept: list[str]) -> None:
        """Right after ``Welcome``: re-send ``LeaseStop`` / ``LeaseExpiry`` for the kept leases."""
        ...

    async def on_lease_ready(self, conn: HostConnection, message: LeaseReady) -> None: ...

    async def on_lease_failed(self, conn: HostConnection, message: LeaseFailed) -> None: ...

    async def on_receipt(self, conn: HostConnection, message: ReceiptPush) -> None: ...

    async def on_lease_ended(self, conn: HostConnection, message: LeaseEnded) -> None: ...

    async def on_device_gone(self, conn: HostConnection, device_pub: str) -> None:
        """A phone of this socket went offline (never called for a phone another socket holds)."""
        ...

    async def on_host_lost(self, conn: HostConnection) -> None: ...


FrameSink = Callable[[str, bytes], Awaitable[None]]


class Hub:
    """Host sockets, message rules and request/response correlation."""

    def __init__(self, settings: Settings, registry: Registry, clock: Clock, *, owner_hotkey: str,
                 is_registered: Callable[[str], Awaitable[bool]], nonce_store: NonceStore | None = None) -> None:
        self._settings = settings
        self._timing = settings.timing
        self._registry = registry
        self._clock = clock
        self._owner_hotkey = owner_hotkey
        self._is_registered = is_registered
        self._nonce_store = nonce_store
        self._events: LeaseEvents | None = None
        self._frames: FrameSink | None = None
        self._by_miner: dict[str, HostConnection] = {}
        self._ids = itertools.count(1)
        self._accepting = True

    def bind(self, events: LeaseEvents, frames: FrameSink) -> None:
        self._events = events
        self._frames = frames

    # ------------------------------------------------------------------ queries

    def connection(self, miner_hotkey: str) -> HostConnection | None:
        conn = self._by_miner.get(miner_hotkey)
        return conn if conn is not None and not conn.closed else None

    def welcomed(self, miner_hotkey: str) -> bool:
        """The miner's socket is connected and its ``Welcome`` went out."""
        conn = self.connection(miner_hotkey)
        return conn is not None and conn.welcomed.is_set()

    def connected_miners(self) -> list[str]:
        return sorted(k for k, c in self._by_miner.items() if not c.closed)

    @property
    def any_connected(self) -> bool:
        return bool(self.connected_miners())

    # ------------------------------------------------------------------ requests to hosts

    async def send_to(self, miner_hotkey: str, message: WireModel) -> bool:
        """Send to the miner's current socket. Returns False if it is not connected."""
        conn = self.connection(miner_hotkey)
        if conn is None:
            return False
        try:
            await conn.send(message)
        except HostGone:
            return False
        return True

    async def request_action(self, miner_hotkey: str, lease_id: str, action: Action, timeout_ms: int,
                             wait_s: float) -> ActionResult:
        """Run an action on the host and wait up to ``wait_s`` (the send included) for ``ActionDone``.

        Raises:
            HostGone: the host is not connected or dropped the socket (:class:`HostDropped` once it had the command).
            TimeoutError: no answer in time.
        """
        conn = self.connection(miner_hotkey)
        if conn is None:
            raise HostGone("host not connected")
        req_id = secrets.token_hex(8)
        future = conn.expect(req_id)
        try:
            async with asyncio.timeout(wait_s):
                await conn.send(ActionCommand(req_id=req_id, lease_id=lease_id, timeout_ms=timeout_ms,
                                              action=action))
                done = await future
        finally:
            conn.pending.pop(req_id, None)
        assert isinstance(done, ActionDone)
        return done.result

    async def request_nonce(self, device_pub: str, nonce: str, validator_hotkey: str, wait_s: float) -> NonceSigned:
        """Ask the phone's host to have ``device_pub`` sign a nonce for ``validator_hotkey`` (a validator, or the
        gateway's own liveness check), waiting up to ``wait_s``, the send included.

        Raises:
            HostGone: the phone is not on a connected socket, or the gateway is shutting down.
            HostDropped: the host's socket went away after it had the ``SignNonce`` (a host cannot turn a nonce it
                will not answer into "not connected" by dropping the socket).
            TimeoutError: no answer in time.
        """
        device = self._registry.get(device_pub)
        conn = self.connection(device.miner_hotkey) if device is not None and device.owned else None
        if conn is None or device is None or device.conn_id != conn.conn_id:
            raise HostGone("phone not connected")
        req_id = secrets.token_hex(8)
        future = conn.expect(req_id)
        try:
            async with asyncio.timeout(wait_s):
                await conn.send(SignNonce(req_id=req_id, device_pub=device_pub, nonce=nonce,
                                          validator_hotkey=validator_hotkey))
                answer = await future
        finally:
            conn.pending.pop(req_id, None)
        assert isinstance(answer, NonceSigned)
        return answer

    # ------------------------------------------------------------------ socket lifecycle

    async def serve(self, ws: WebSocket) -> None:
        """Handle one host socket until it closes."""
        if not self._accepting:
            await ws.close(code=WS_SHUTDOWN)
            return
        caller = await authenticate_websocket(ws, self_hotkey_ss58=self._owner_hotkey, allowed=self._is_registered,
                                              nonce_store=self._nonce_store)
        if caller is None:
            return
        await ws.accept()
        abort = ws.scope.get(ABORT_SCOPE_KEY)
        conn: HostConnection | None = None
        try:
            hello = await self._receive_hello(ws, caller)
            conn = HostConnection(conn_id=next(self._ids), miner_hotkey=caller, ws=ws, hello=hello,
                                  abort_transport=abort)
            await self._attach(conn)
            await self._read_loop(conn)
        except HubViolation as exc:
            host_fault(caller, exc.code, str(exc)[:200])
            await close_socket(ws, abort, code=WS_POLICY_VIOLATION, reason=str(exc)[:120])
        except (WebSocketDisconnect, HostGone):
            pass
        finally:
            if conn is not None:
                await self._detach(conn)

    async def _receive_hello(self, ws: WebSocket, caller: str) -> Hello:
        try:
            async with asyncio.timeout(HELLO_TIMEOUT_S):
                text = await ws.receive_text()
        except TimeoutError:
            raise HubViolation("no_hello") from None
        except KeyError:  # a binary frame where text was expected
            raise HubViolation("hello_not_text", "hello must be a text frame") from None
        if len(text) > MAX_HELLO_BYTES:
            raise HubViolation("hello_too_large")
        message = _parse(text)
        if not isinstance(message, Hello):
            raise HubViolation("first_not_hello", "first message must be hello")
        if message.miner_hotkey != caller:
            raise HubViolation("hello_hotkey", "hello names another miner hotkey")
        return message

    async def _attach(self, conn: HostConnection) -> None:
        events = self._require_events()
        old = self._by_miner.get(conn.miner_hotkey)
        self._by_miner[conn.miner_hotkey] = conn  # sends for the miner now wait for this socket's Welcome
        HOSTS_CONNECTED.set(len(self.connected_miners()))
        if old is not None and not old.detached:
            log.info("host reconnected, replacing the old socket", extra={"event": "host_replaced",
                                                                         "miner_hotkey": conn.miner_hotkey})
            await self._detach(old, notify=False)
            await old.close(WS_REPLACED, "replaced by a new connection")
        for announcement in conn.hello.devices:
            if conn.closed:
                break
            await self._announce(conn, announcement)
        if conn.closed:  # replaced or dropped while its Hello was announced: it reconciles nothing
            raise HostGone("host socket closed during its hello")
        kept = await events.on_hello(conn, conn.hello)
        t = self._timing
        await conn.send(Welcome(
            gateway_hotkey=self._owner_hotkey, netuid=self._settings.netuid, server_time_ms=self._clock(),
            receipt_interval_ms=int(t.receipt_interval_s * 1000), attest_period_blocks=t.attest_period_blocks,
            ledger_period_ms=t.ledger_period_ms, lease_reconnect_grace_ms=int(t.lease_reconnect_grace_s * 1000),
            open_leases=kept))
        conn.welcome(self._clock())
        await events.after_welcome(conn, kept)
        log.info("host connected", extra={"event": "host_connected", "miner_hotkey": conn.miner_hotkey,
                                          "devices": len(conn.devices), "open_leases": len(kept)})

    async def _detach(self, conn: HostConnection, *, notify: bool = True) -> None:
        self._registry.disconnect(conn.conn_id)  # every time: nothing may stay bound to a socket that is gone
        if conn.detached:
            return
        conn.detached = True
        conn.mark_closed()
        conn.fail_pending(shutting_down=self._require_events().shutting_down)
        if self._by_miner.get(conn.miner_hotkey) is conn:
            del self._by_miner[conn.miner_hotkey]
        HOSTS_CONNECTED.set(len(self.connected_miners()))
        if notify:
            await self._require_events().on_host_lost(conn)
        log.info("host disconnected", extra={"event": "host_disconnected", "miner_hotkey": conn.miner_hotkey})

    async def close_all(self) -> None:
        """Stop accepting and close every host socket at once (gateway shutdown; leases survive for the grace)."""
        self._accepting = False
        await asyncio.gather(*(conn.close(WS_SHUTDOWN, "gateway shutting down")
                               for conn in list(self._by_miner.values())))

    async def ping_loop(self) -> None:
        """Ping every welcomed host each ``hub_ping_s`` (hosts estimate the clock offset from it), all at once: a
        ping the host does not take within the interval, or :data:`PONG_TIMEOUT_PINGS` intervals without a ``Pong``,
        drop its socket. Sockets that closed meanwhile are detached."""
        every_s = self._timing.hub_ping_s
        while True:
            await asyncio.sleep(every_s)
            await self._ping_all(every_s)

    async def _ping_all(self, every_s: float) -> None:
        silent_before = self._clock() - int(PONG_TIMEOUT_PINGS * every_s * 1000)
        pings = []
        for conn in list(self._by_miner.values()):
            if conn.closed:
                await self._detach(conn)
            elif not conn.welcomed.is_set():
                continue  # still announcing its Hello
            elif conn.silent_since(silent_before):
                host_fault(conn.miner_hotkey, "no_pong", "the host answers no pings, dropping its socket")
                conn.abort()
                await self._detach(conn)
            else:
                pings.append(self._ping(conn, min(HOST_SEND_TIMEOUT_S, every_s)))
        await asyncio.gather(*pings)

    async def _ping(self, conn: HostConnection, timeout_s: float) -> None:
        with contextlib.suppress(HostGone):
            await conn.send(Ping(t_ms=self._clock()), timeout_s=timeout_s)

    # ------------------------------------------------------------------ messages

    async def _read_loop(self, conn: HostConnection) -> None:
        while not conn.closed:
            conn.waiting_since_ms = self._clock()
            message = await conn.ws.receive()
            conn.waiting_since_ms = None
            if message["type"] == "websocket.disconnect":
                return
            conn.last_pong_ms = self._clock()  # any message shows the host is there
            data, text = message.get("bytes"), message.get("text")
            size = len(data) if data is not None else len(text or "")
            if size > MAX_HOST_MESSAGE_BYTES:  # before anything is parsed
                raise HubViolation("message_too_large")
            if data is not None:
                await self._on_frame(conn, data)
            elif text is not None:
                parsed = _parse(text)
                if len(text) > _MAX_BYTES.get(type(parsed), MAX_HOST_MESSAGE_BYTES):
                    raise HubViolation("message_too_large", f"{parsed.type} too large")
                await self._dispatch(conn, parsed)

    async def _dispatch(self, conn: HostConnection, message: WireModel) -> None:
        events = self._require_events()
        if isinstance(message, DeviceUpdate):
            await self._announce(conn, message.device)
        elif isinstance(message, DeviceGone):
            self._own_device(conn, message.device_pub)
            conn.devices.discard(message.device_pub)
            if self._registry.gone(conn.conn_id, message.device_pub):
                await events.on_device_gone(conn, message.device_pub)
            else:  # announced here, but another socket holds it: its leases are none of this host's business
                host_fault(conn.miner_hotkey, "foreign_device_gone", "device_gone for a phone of another socket",
                           message.device_pub)
        elif isinstance(message, BundlePush):
            await self._on_bundle(conn, message)
        elif isinstance(message, LeaseReady):
            await self._own_lease(conn, message.lease_id)
            self._own_device(conn, message.device_pub)
            self._own_receipt(conn, message.start_receipt.body.miner_hotkey)
            await events.on_lease_ready(conn, message)
            await self._ack(conn, message.outbox_id)
        elif isinstance(message, LeaseFailed):
            await self._own_lease(conn, message.lease_id)
            await events.on_lease_failed(conn, message)
        elif isinstance(message, ReceiptPush):
            await self._own_lease(conn, message.lease_id)
            self._own_receipt(conn, message.receipt.body.miner_hotkey)
            await events.on_receipt(conn, message)
            await self._ack(conn, message.outbox_id)
        elif isinstance(message, LeaseEnded):
            await self._own_lease(conn, message.lease_id)
            if message.end_receipt is not None:
                self._own_receipt(conn, message.end_receipt.body.miner_hotkey)
            await events.on_lease_ended(conn, message)
            await self._ack(conn, message.outbox_id)
        elif isinstance(message, ActionDone):
            await self._own_lease(conn, message.lease_id)
            self._resolve(conn, message.req_id, message)
        elif isinstance(message, NonceSigned):
            self._own_device(conn, message.device_pub)
            self._resolve(conn, message.req_id, message)
        elif isinstance(message, Pong):
            conn.last_pong_ms = self._clock()
        else:  # a second Hello
            raise HubViolation("unexpected_message", f"unexpected {type(message).__name__}")

    @staticmethod
    async def _ack(conn: HostConnection, outbox_id: int | None) -> None:
        """Tell the host its outbox message is handled (it was handled and committed before this is called)."""
        if outbox_id is not None:
            await conn.send(Ack(outbox_ids=[outbox_id]))

    async def _announce(self, conn: HostConnection, announcement: DeviceAnnouncement) -> None:
        pub = announcement.device_pub
        if pub not in conn.devices and len(conn.devices) >= MAX_DEVICES_PER_HOST:
            raise HubViolation("too_many_devices", f"more than {MAX_DEVICES_PER_HOST} devices on one socket")
        conn.devices.add(pub)
        try:
            device = await self._registry.announce(conn.conn_id, conn.miner_hotkey, announcement,
                                                   live=lambda: not conn.closed)
        except Exception:  # never let a registry defect close the socket
            log.exception("announcement failed", extra={"event": "announce_error", "device_pub": pub})
            return
        if conn.closed:  # the socket went while the chain was verified: the registry bound nothing to it
            conn.devices.discard(pub)
            return
        if device is None or not device.owned:
            host_fault(conn.miner_hotkey, "unproven_announcement", "announcement does not prove its device_pub"
                       + ("" if device is not None else " (ignored)"), pub)

    async def _on_bundle(self, conn: HostConnection, message: BundlePush) -> None:
        bundle = message.bundle
        if bundle.miner_hotkey != conn.miner_hotkey:
            raise HubViolation("bundle_hotkey", "bundle names another miner hotkey")
        self._own_device(conn, bundle.device_pub)
        try:
            await self._registry.add_bundle(conn.conn_id, bundle)
        except Exception:  # the bundle is rejected; the socket and every other phone on it stay up
            log.exception("bundle handling failed", extra={"event": "bundle_error", "device_pub": bundle.device_pub})

    async def _on_frame(self, conn: HostConnection, data: bytes) -> None:
        try:
            lease_id, _t_ms, jpeg = decode_frame(data)
        except ValueError:
            raise HubViolation("malformed_frame") from None
        owner = self._require_events().live_owner(lease_id)
        if owner is None:
            return  # the lease is over (or unknown): nobody watches it, and no database read
        if owner != conn.miner_hotkey:
            raise HubViolation("lease_owner", "lease was not given to this miner")
        if self._frames is not None:
            await self._frames(lease_id, jpeg)

    @staticmethod
    def _own_device(conn: HostConnection, device_pub: str) -> None:
        if device_pub not in conn.devices:
            raise HubViolation("not_announced", "device was not announced on this socket")

    @staticmethod
    def _own_receipt(conn: HostConnection, miner_hotkey: str) -> None:
        if miner_hotkey != conn.miner_hotkey:
            raise HubViolation("receipt_hotkey", "receipt names another miner hotkey")

    async def _own_lease(self, conn: HostConnection, lease_id: str) -> None:
        owner = await self._require_events().lease_owner(lease_id)
        if owner != conn.miner_hotkey:
            raise HubViolation("lease_owner", "lease was not given to this miner")

    @staticmethod
    def _resolve(conn: HostConnection, req_id: str, message: WireModel) -> None:
        future = conn.pending.get(req_id)
        if future is not None and not future.done():
            future.set_result(message)

    def _require_events(self) -> LeaseEvents:
        if self._events is None:
            raise RuntimeError("hub is not bound to a lease service")
        return self._events


def host_fault(miner_hotkey: str, reason: str, detail: str, device_pub: str | None = None) -> None:
    """Count a host fault under its fixed ``reason`` and log the detail."""
    HOST_FAULTS.inc(reason=reason)
    extra = {"event": "host_fault", "miner_hotkey": miner_hotkey, "reason": reason}
    if device_pub is not None:
        extra["device_pub"] = device_pub
    log.warning("host fault: %s", detail, extra=extra)


def _parse(text: str) -> WireModel:
    try:
        message = _HOST_MESSAGE.validate_json(text)
    except ValidationError as exc:
        detail = exc.errors()[0]["msg"] if exc.errors() else "bad json"
        raise HubViolation("bad_message", f"invalid message: {detail}"[:200]) from None
    assert isinstance(message, WireModel)
    return message
