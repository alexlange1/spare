"""The host's hub link to the gateway (``WS /v1/hub``, docs/ARCHITECTURE.md D8, ``protocol/hub.py``).

Handshake: the upgrade request carries btauth headers bound to the subnet owner hotkey, which the gateway answers
for (``Settings.owner_hotkey`` or, when unset, ``TrustInfo.owner_hotkey`` from the gateway's ``GET /v1/trust``;
the gateway has no hotkey of its own). The host sends ``Hello`` (enrolled
phones, open leases, process start time) and waits for ``Welcome`` (a ``Ping`` or ``Ack`` that overtakes it is
skipped, anything else breaks the handshake). It then reconciles (sessions the gateway does
not know are ended on the phone; buffered messages of leases the gateway dropped are discarded), replays the
outbox, re-sends its current bundles and serves gateway commands.

Outbox delivery: ``LeaseReady``, ``ReceiptPush`` and ``LeaseEnded`` are written to SQLite before they are sent.
The sender drains the outbox in creation order, in batches, each message carrying its outbox row as ``outbox_id``.
The gateway answers ``Ack`` with the ids once their effect is committed to its database; only acknowledged rows are
deleted. A batch not acknowledged within ``ack_timeout_s`` drops the link, and everything still buffered is
replayed after the next ``Welcome`` (the gateway dedupes on ``(lease_id, seq)``). WebSocket pings only check that
the gateway is alive: a pong says the frames arrived, not that they were stored.

Clock: each ``Ping`` gives a gateway-clock sample (``t_ms`` plus half the WebSocket round trip), and ``Welcome``
one from the Hello/Welcome round trip; :class:`~spare.miner.clock.GatewayClock` keeps the median of five.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Annotated
from urllib.parse import urlsplit, urlunsplit

import httpx
from pydantic import Field, TypeAdapter, ValidationError
from websockets.asyncio.client import ClientConnection

from ..chain.keys import KeyBundle
from ..protocol.attest import AttestationBundle
from ..protocol.devices import DeviceAnnouncement
from ..protocol.hub import (
    HUB_PATH,
    Ack,
    ActionCommand,
    BundlePush,
    DeviceUpdate,
    GatewayMessage,
    Hello,
    LeaseEnded,
    LeaseExpiry,
    LeaseReady,
    LeaseStart,
    LeaseStop,
    Ping,
    Pong,
    ReceiptPush,
    SignNonce,
    StreamControl,
    Welcome,
)
from ..protocol.trust import TrustInfo
from .clock import GatewayClock
from .fleet import Fleet
from .link import Backoff, LinkError, TaskSet, WsLink, first_completed
from .metrics import MinerMetrics
from .sessions import SessionManager
from .store import MinerStore, OutboxEntry

log = logging.getLogger(__name__)

_GATEWAY_MESSAGE: TypeAdapter[GatewayMessage] = TypeAdapter(GatewayMessage)
_OUTBOX_MESSAGE: TypeAdapter[LeaseReady | ReceiptPush | LeaseEnded] = TypeAdapter(
    Annotated[LeaseReady | ReceiptPush | LeaseEnded, Field(discriminator="type")])
TRUST_PATH = "/v1/trust"
OUTBOX_BATCH = 64


def hub_url(gateway_url: str) -> str:
    """``ws(s)://<gateway>/v1/hub`` for an ``http(s)://`` (or ``ws(s)://``) gateway base URL."""
    parts = urlsplit(gateway_url)
    scheme = {"http": "ws", "https": "wss", "ws": "ws", "wss": "wss"}.get(parts.scheme)
    if scheme is None or not parts.netloc:
        raise ValueError(f"gateway url {gateway_url!r} is not http(s) or ws(s)")
    path = parts.path.rstrip("/") + HUB_PATH
    return urlunsplit((scheme, parts.netloc, path, "", ""))


async def fetch_gateway_hotkey(gateway_url: str, *, timeout_s: float = 10.0,
                               transport: httpx.AsyncBaseTransport | None = None) -> str:
    """The hub's btauth receiver: ``TrustInfo.owner_hotkey`` from the gateway's ``GET /v1/trust``.

    Raises:
        LinkError: the document is not a :class:`~spare.protocol.trust.TrustInfo`.
    """
    base = gateway_url.replace("ws://", "http://", 1).replace("wss://", "https://", 1).rstrip("/")
    async with httpx.AsyncClient(timeout=timeout_s, transport=transport) as client:
        response = await client.get(base + TRUST_PATH)
        response.raise_for_status()
        body = response.content
    try:
        trust = TrustInfo.model_validate_json(body)
    except ValidationError as exc:
        raise LinkError("the gateway trust document is not a TrustInfo") from exc
    return trust.owner_hotkey


class HubClient(WsLink):
    """The hub link. Also the :class:`~spare.miner.sessions.HubSink` of the session manager."""

    def __init__(self, gateway_url: str, *, signer: KeyBundle, gateway_hotkey: str | None, fleet: Fleet,
                 sessions: SessionManager, store: MinerStore, clock: GatewayClock,
                 bundles: Callable[[], list[AttestationBundle]], host_version: str, boot_ms: int,
                 nonce_timeout_s: float = 5.0, ack_timeout_s: float = 10.0, backoff: Backoff | None = None,
                 trust_resolver: Callable[[], Awaitable[str]] | None = None,
                 metrics: MinerMetrics | None = None, plaintext_bundles: bool = True) -> None:
        receiver: str | Callable[[], Awaitable[str]]
        if gateway_hotkey:
            receiver = gateway_hotkey
        else:
            receiver = trust_resolver or (lambda: fetch_gateway_hotkey(gateway_url))
        super().__init__("hub", hub_url(gateway_url), signer=signer, receiver=receiver, backoff=backoff,
                         plaintext_bundles=plaintext_bundles)
        self._hotkey = signer.hotkey_ss58
        self._fleet = fleet
        self._sessions = sessions
        self._store = store
        self._clock = clock
        self._bundles = bundles
        self._host_version = host_version
        self._boot_ms = boot_ms
        self._nonce_timeout_s = nonce_timeout_s
        self._ack_timeout_s = ack_timeout_s
        self._metrics = metrics or MinerMetrics()
        self._outbox_event = asyncio.Event()
        self._unacked: set[int] = set()  # outbox ids of the batch in flight that the gateway has not acknowledged
        self._acked = asyncio.Event()
        self._welcome: Welcome | None = None
        self._handlers = TaskSet("hub")
        sessions.set_sink(self)

    @property
    def welcome(self) -> Welcome | None:
        """The last ``Welcome`` received (gateway parameters)."""
        return self._welcome

    def outbox_changed(self) -> None:
        self._outbox_event.set()

    # ------------------------------------------------------------------ session

    async def _session(self, ws: ClientConnection) -> None:
        announced = self._fleet.announcements()
        hello = Hello(miner_hotkey=self._hotkey, host_version=self._host_version, boot_ms=self._boot_ms,
                      devices=announced[:512], open_leases=await self._sessions.hello_leases())
        sent_ms = self._clock.host_ms()
        await self._send_text(ws, hello)
        welcome = await self._recv_welcome(ws)
        peer = self._peer
        if peer is not None and welcome.gateway_hotkey != peer:
            raise LinkError("the gateway answered with another hotkey than it authenticated for")
        self._clock.observe(welcome.server_time_ms, self._clock.host_ms() - sent_ms)
        self._metrics.clock_offset.set(self._clock.offset_ms)
        self._welcome = welcome
        self._unacked = set()
        self._sessions.set_receipt_interval(welcome.receipt_interval_ms)
        self._sessions.set_expiry_grace(welcome.lease_reconnect_grace_ms)
        dropped = await self._sessions.reconcile(set(welcome.open_leases))
        if dropped:
            log.warning("gateway dropped %d leases while away", len(dropped), extra={"event": "hub_reconciled"})
        self._mark_up()
        self._metrics.link_up.set(1, link=self.name)
        try:
            await self._after_welcome(ws, announced)
            await first_completed(self._drain_outbox(ws), self._read_loop(ws))
        finally:
            self._metrics.link_up.set(0, link=self.name)
            await self._handlers.cancel_all()

    async def _recv_welcome(self, ws: ClientConnection) -> Welcome:
        """The gateway's answer to Hello. A ``Ping`` or ``Ack`` that overtakes the ``Welcome`` (the gateway may ping
        while it still checks the announced phones) is skipped; any other message first breaks the handshake."""
        async with asyncio.timeout(self._handshake_timeout_s):
            while True:
                message = await self._recv_json(ws, _GATEWAY_MESSAGE)
                if isinstance(message, Welcome):
                    return message
                if not isinstance(message, Ping | Ack):
                    raise LinkError(f"expected welcome, got {message.type}")
                log.debug("%s before the welcome skipped", message.type, extra={"event": "hub_early_message"})

    async def _after_welcome(self, ws: ClientConnection, announced: list[DeviceAnnouncement]) -> None:
        """Announce phones that changed during the handshake and re-send the current bundles."""
        before = {a.device_pub: a for a in announced}
        for ann in self._fleet.announcements():
            if before.get(ann.device_pub) != ann:
                await self._send_text(ws, DeviceUpdate(device=ann))
        if self.carries_bundles:
            for bundle in self._bundles():
                await self._send_text(ws, BundlePush(bundle=bundle))

    async def _read_loop(self, ws: ClientConnection) -> None:
        async for raw in ws:
            if isinstance(raw, bytes):
                continue
            try:
                msg = _GATEWAY_MESSAGE.validate_json(raw)
            except ValidationError as exc:
                log.warning("bad message from the gateway: %s", exc.errors()[0].get("msg", "invalid"),
                            extra={"event": "hub_bad_message"})
                continue
            await self._dispatch(ws, msg)
        raise LinkError("the gateway closed the hub")

    async def _dispatch(self, ws: ClientConnection, msg: GatewayMessage) -> None:
        match msg:
            case Ping():
                self._on_ping(msg)
                await self._send_text(ws, Pong(t_ms=self._clock.host_ms(), echo_t_ms=msg.t_ms))
            case LeaseStart():
                self._handlers.spawn(self._sessions.handle_start(msg), name=f"start-{msg.lease_id}")
            case LeaseExpiry():
                await self._sessions.handle_expiry(msg)
            case LeaseStop():
                self._handlers.spawn(self._sessions.handle_stop(msg), name=f"stop-{msg.lease_id}")
            case ActionCommand():
                self._handlers.spawn(self._run_action(msg), name=f"action-{msg.req_id}")
            case SignNonce():
                self._handlers.spawn(self._sign(msg), name=f"nonce-{msg.req_id}")
            case StreamControl():
                await self._sessions.handle_stream(msg)
            case Ack():
                self._unacked.difference_update(msg.outbox_ids)
                self._acked.set()
            case Welcome():
                log.warning("unexpected second welcome ignored", extra={"event": "hub_bad_message"})

    def _on_ping(self, ping: Ping) -> None:
        rtt_ms = 0.0
        ws = self._ws
        if ws is not None and ws.latency:
            rtt_ms = ws.latency * 1000
        self._clock.observe(ping.t_ms, rtt_ms)
        self._metrics.clock_offset.set(self._clock.offset_ms)

    async def _run_action(self, cmd: ActionCommand) -> None:
        done = await self._sessions.handle_action(cmd)
        if not await self.send(done):
            log.info("action result not delivered (hub down)", extra={"event": "action_undelivered",
                                                                     "lease_id": cmd.lease_id})

    async def _sign(self, req: SignNonce) -> None:
        signed = await self._fleet.answer_nonce(req, self._nonce_timeout_s)
        self._metrics.nonces.inc(link=self.name, ok=str(signed.error is None).lower())
        await self.send(signed)

    # ------------------------------------------------------------------ outbox

    async def _drain_outbox(self, ws: ClientConnection) -> None:
        """Send buffered messages in order; delete them once the gateway acknowledged them."""
        while True:
            self._outbox_event.clear()
            entries = await self._store.pending(limit=OUTBOX_BATCH)
            if not entries:
                self._metrics.outbox.set(0)
                await self._outbox_event.wait()
                continue
            await self._send_batch(ws, entries)

    async def _send_batch(self, ws: ClientConnection, entries: list[OutboxEntry]) -> None:
        ids = [e.id for e in entries]
        self._unacked = set(ids)
        for entry in entries:
            message = _OUTBOX_MESSAGE.validate_json(entry.payload).model_copy(update={"outbox_id": entry.id})
            async with self._send_lock:
                await ws.send(message.model_dump_json())
        try:
            async with asyncio.timeout(self._ack_timeout_s):
                while self._unacked:
                    self._acked.clear()
                    await self._acked.wait()
        except TimeoutError:
            raise LinkError("the gateway did not acknowledge buffered messages") from None
        done = await self._store.ack(ids)
        self._metrics.outbox_acked.inc(len(entries))
        self._metrics.outbox.set(await self._store.outbox_size())
        if done:
            log.debug("leases handed over: %s", done)
