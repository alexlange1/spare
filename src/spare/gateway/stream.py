"""Live screen for renters: ``POST /v1/leases/{id}/view-ticket`` and ``WS /v1/leases/{id}/stream``.

Browsers cannot set ``Authorization`` on a WebSocket, so a renter first mints a one-time view ticket
(random 256 bit, 60 s, single use, bound to the lease; a lease has at most :data:`MAX_TICKETS_PER_LEASE` live
tickets, a new one replaces its oldest) and sends it as the first text message ``{"ticket": "<hex>"}``. The socket
needs no key until then, so that message is looked at only if it is text of at most :data:`MAX_FIRST_MESSAGE_BYTES`
(else the socket closes with 1009, unparsed) and is then read strictly (an object whose ``ticket`` is 64 lower-case
hex). The socket then receives binary JPEG frames (the hub's SPF1 header stripped) and JSON text events
``{"event": "ended", "reason": ...}``; a viewer only listens, so anything it sends ends its stream. The ``Origin``
header, when present, must be in the allowlist (:func:`stream_origins`: the gateway's own public origin plus
``GatewayConfig.allowed_origins``, e.g. the website whose console opens the stream). Frames are dropped, never
queued, for slow viewers. The first viewer of a lease turns the host's frame stream on (``StreamControl``), the last
one turns it off.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import secrets
from collections import OrderedDict, deque
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

from fastapi import WebSocket, WebSocketDisconnect

from ..protocol.leases import EndReason
from ..protocol.renter import ViewTicket
from .util import Clock

log = logging.getLogger(__name__)

TICKET_TTL_MS = 60_000
MAX_TICKETS_PER_LEASE = 4
FIRST_MESSAGE_TIMEOUT_S = 10.0
MAX_FIRST_MESSAGE_BYTES = 256  # {"ticket": "<64 hex>"} is under 80 bytes
QUEUE_FRAMES = 2
WS_POLICY_VIOLATION = 1008
WS_TOO_BIG = 1009
_TICKET = re.compile(r"[0-9a-f]{64}")

StreamControlFn = Callable[[str, bool], Awaitable[None]]
LeaseActiveFn = Callable[[str], bool]


def origin_of(url: str) -> str:
    """``scheme://host[:port]`` of a URL, as browsers send it in ``Origin``."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def stream_origins(public_url: str, extra: Iterable[str] = ()) -> list[str]:
    """The Origins allowed on the live-stream socket: the origin of ``public_url`` (always) plus ``extra``."""
    origins = [origin_of(public_url).lower()]
    for origin in extra:
        normalized = origin.strip().rstrip("/").lower()
        if normalized and normalized not in origins:
            origins.append(normalized)
    return origins


@dataclass(frozen=True)
class _Ticket:
    lease_id: str
    expires_ms: int


class StreamHub:
    """View tickets, viewer queues per lease and the fan-out of host frames."""

    def __init__(self, clock: Clock, allowed_origins: Iterable[str]) -> None:
        self._clock = clock
        self._origins = frozenset(o.rstrip("/").lower() for o in allowed_origins)
        self._tickets: OrderedDict[str, _Ticket] = OrderedDict()  # in issue order, so in expiry order (one TTL)
        self._lease_tickets: dict[str, deque[str]] = {}  # lease_id -> its live tickets, oldest first
        self._viewers: dict[str, set[asyncio.Queue[bytes | str]]] = {}
        self._control: StreamControlFn | None = None
        self._is_active: LeaseActiveFn | None = None

    def bind(self, control: StreamControlFn, is_active: LeaseActiveFn) -> None:
        self._control = control
        self._is_active = is_active

    def viewers(self, lease_id: str) -> int:
        return len(self._viewers.get(lease_id, ()))

    # ------------------------------------------------------------------ tickets

    def issue(self, lease_id: str) -> ViewTicket:
        """A single-use ticket for ``lease_id`` (the caller checked that the renter owns the active lease). Expired
        tickets are dropped from the oldest end, and the lease's oldest ticket gives way to a new one beyond
        :data:`MAX_TICKETS_PER_LEASE`."""
        now = self._clock()
        while self._tickets:
            oldest, entry = next(iter(self._tickets.items()))
            if entry.expires_ms > now:
                break
            self._forget(oldest)
        live = self._lease_tickets.get(lease_id)
        if live is not None and len(live) >= MAX_TICKETS_PER_LEASE:
            self._forget(live[0])
        ticket = secrets.token_hex(32)
        expires = now + TICKET_TTL_MS
        self._tickets[ticket] = _Ticket(lease_id, expires)
        self._lease_tickets.setdefault(lease_id, deque()).append(ticket)
        return ViewTicket(ticket=ticket, expires_ms=expires)

    def redeem(self, ticket: str, lease_id: str) -> bool:
        entry = self._tickets.get(ticket)
        self._forget(ticket)
        return entry is not None and entry.lease_id == lease_id and entry.expires_ms > self._clock()

    def _forget(self, ticket: str) -> None:
        entry = self._tickets.pop(ticket, None)
        if entry is None:
            return
        live = self._lease_tickets[entry.lease_id]
        live.remove(ticket)  # at most MAX_TICKETS_PER_LEASE entries
        if not live:
            del self._lease_tickets[entry.lease_id]

    # ------------------------------------------------------------------ fan-out

    async def publish(self, lease_id: str, jpeg: bytes) -> None:
        """Hand one JPEG to every viewer of ``lease_id`` (dropping the oldest frame of a full queue)."""
        for queue in list(self._viewers.get(lease_id, ())):
            _offer(queue, jpeg)

    async def end(self, lease_id: str, reason: EndReason) -> None:
        """Tell every viewer that the lease ended; their sockets close."""
        event = json.dumps({"event": "ended", "reason": reason.value})
        for queue in list(self._viewers.get(lease_id, ())):
            _offer(queue, event)

    # ------------------------------------------------------------------ socket

    def origin_allowed(self, origin: str | None) -> bool:
        """Non-browser clients send no Origin; browsers must come from an allowed origin."""
        return origin is None or origin.rstrip("/").lower() in self._origins

    async def serve(self, ws: WebSocket, lease_id: str) -> None:
        """Handle one viewer socket until the lease ends or the viewer leaves."""
        if not self.origin_allowed(ws.headers.get("origin")):
            await ws.close(code=WS_POLICY_VIOLATION, reason="origin not allowed")
            return
        await ws.accept()
        if not await self._check_ticket(ws, lease_id):
            return
        queue: asyncio.Queue[bytes | str] = asyncio.Queue(maxsize=QUEUE_FRAMES)
        first = not self._viewers.get(lease_id)
        self._viewers.setdefault(lease_id, set()).add(queue)
        if first and self._control is not None:
            await self._control(lease_id, True)
        try:
            await self._pump(ws, queue)
        finally:
            viewers = self._viewers.get(lease_id, set())
            viewers.discard(queue)
            if not viewers:
                self._viewers.pop(lease_id, None)
                if self._control is not None:
                    with contextlib.suppress(Exception):
                        await self._control(lease_id, False)

    async def _check_ticket(self, ws: WebSocket, lease_id: str) -> bool:
        ticket = None
        try:
            async with asyncio.timeout(FIRST_MESSAGE_TIMEOUT_S):
                first = await ws.receive()
        except (TimeoutError, WebSocketDisconnect, RuntimeError):
            pass  # no ticket in time
        else:
            if first["type"] == "websocket.disconnect":
                return False
            text = first.get("text")
            if text is None or len(text) > MAX_FIRST_MESSAGE_BYTES:  # binary or too long: never parsed
                await _close(ws, WS_TOO_BIG, "the first message must be a ticket of a few bytes")
                return False
            ticket = _ticket_of(text)
        active = self._is_active is not None and self._is_active(lease_id)
        if ticket is None or not self.redeem(ticket, lease_id) or not active:
            await _close(ws, WS_POLICY_VIOLATION, "invalid ticket or lease not active")
            return False
        return True

    @staticmethod
    async def _pump(ws: WebSocket, queue: asyncio.Queue[bytes | str]) -> None:
        """Send the queued frames and events until the lease ends or the viewer goes; anything the viewer sends
        ends its stream (it is never read on)."""
        listener = asyncio.create_task(ws.receive())
        try:
            while True:
                getter = asyncio.create_task(queue.get())
                done, _ = await asyncio.wait({getter, listener}, return_when=asyncio.FIRST_COMPLETED)
                if getter not in done:
                    getter.cancel()
                    message = None if listener.cancelled() or listener.exception() else listener.result()
                    if message is not None and message["type"] != "websocket.disconnect":
                        await _close(ws, WS_POLICY_VIOLATION, "viewers send nothing")
                    return
                item = getter.result()
                if isinstance(item, bytes):
                    await ws.send_bytes(item)
                else:
                    await ws.send_text(item)
                    await ws.close()
                    return
        except (WebSocketDisconnect, RuntimeError, OSError):
            return
        finally:
            listener.cancel()
            with contextlib.suppress(asyncio.CancelledError, WebSocketDisconnect, RuntimeError):
                await listener


def _ticket_of(text: str) -> str | None:
    """The ticket of a first message ``{"ticket": "<64 lower-case hex>"}``, or None."""
    try:
        message = json.loads(text)
    except ValueError:
        return None
    ticket = message.get("ticket") if isinstance(message, dict) else None
    return ticket if isinstance(ticket, str) and _TICKET.fullmatch(ticket) else None


async def _close(ws: WebSocket, code: int, reason: str) -> None:
    with contextlib.suppress(RuntimeError, OSError):
        await ws.close(code=code, reason=reason)


def _offer(queue: asyncio.Queue[bytes | str], item: bytes | str) -> None:
    if isinstance(item, str):  # control events must arrive: make room
        while queue.full():
            queue.get_nowait()
    elif queue.full():
        queue.get_nowait()
    queue.put_nowait(item)
