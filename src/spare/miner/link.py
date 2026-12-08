"""Outbound WebSocket links of the miner host (hub to the gateway, probe links to validators).

:class:`WsLink` owns the reconnect loop: it signs the upgrade request with btauth (``GET``, empty body, bound to
the receiver's hotkey), runs the subclass's session until the socket closes, then waits a jittered exponential
backoff (full jitter, reset after a session that got past its handshake, unless the session ended because the peer
flooded it, :class:`LinkFlooded`) and dials again. Sends are serialized
per socket. Subclasses implement :meth:`WsLink._session`; the btauth nonce of the current upgrade request is
:attr:`WsLink._auth_nonce` (validators sign it in their welcome). A ``ws://`` link carries attestation bundles
(they hold the phones' serial chains) only with ``plaintext_bundles`` (:attr:`WsLink.carries_bundles`).

:class:`TaskSet` tracks background tasks; :meth:`TaskSet.spawn_supervised` restarts a long-lived loop that fails.
"""

from __future__ import annotations

import abc
import asyncio
import logging
import random
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

import httpx
from pydantic import TypeAdapter
from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import ConnectionClosed, InvalidHandshake, InvalidURI

from ..chain.keys import KeyBundle
from ..net.btauth import NONCE_HEADER, websocket_headers
from ..protocol.common import WireModel

log = logging.getLogger(__name__)

MAX_MESSAGE_BYTES = 16 * 1024 * 1024


class LinkState(StrEnum):
    IDLE = "idle"
    CONNECTING = "connecting"
    CONNECTED = "connected"
    BACKOFF = "backoff"
    STOPPED = "stopped"


class LinkError(RuntimeError):
    """The peer broke the protocol (bad handshake reply, wrong hotkey); the link reconnects after backoff."""


class LinkFlooded(LinkError):
    """The peer sent far more than the protocol allows: the link closes, and its backoff keeps growing as if the
    handshake had not succeeded, so a peer that floods every connection is dialled more and more slowly."""


@dataclass(frozen=True)
class LinkStatus:
    """Public view of a link for the status page (no secrets)."""

    name: str
    url: str
    state: LinkState
    peer_hotkey: str | None
    connected_since_ms: int | None
    connects: int
    last_error: str | None


class Backoff:
    """Exponential backoff with full jitter: ``uniform(0, min(cap, base * factor**n))``, never below ``floor``."""

    def __init__(self, *, base_s: float = 0.5, cap_s: float = 30.0, factor: float = 2.0, floor_s: float = 0.05,
                 rng: random.Random | None = None) -> None:
        if base_s <= 0 or cap_s < base_s or factor < 1:
            raise ValueError("need 0 < base_s <= cap_s and factor >= 1")
        self._base, self._cap, self._factor, self._floor = base_s, cap_s, factor, floor_s
        self._attempt = 0
        self._rng = rng or random.Random()  # noqa: S311 - jitter, not cryptography

    def next_delay(self) -> float:
        ceiling = min(self._cap, self._base * self._factor ** min(self._attempt, 32))
        self._attempt += 1
        return max(self._floor, self._rng.uniform(0, ceiling))

    def reset(self) -> None:
        self._attempt = 0

    @property
    def attempt(self) -> int:
        return self._attempt


ReceiverResolver = Callable[[], Awaitable[str]]


class WsLink(abc.ABC):
    """One outbound, btauth-authenticated WebSocket with automatic reconnects."""

    def __init__(self, name: str, url: str, *, signer: KeyBundle, receiver: str | ReceiverResolver,
                 backoff: Backoff | None = None, open_timeout_s: float = 10.0, handshake_timeout_s: float = 10.0,
                 max_message_bytes: int = MAX_MESSAGE_BYTES, plaintext_bundles: bool = True) -> None:
        if not url.startswith(("ws://", "wss://")):
            raise ValueError(f"{name}: link url must be ws:// or wss://")
        self.name = name
        self.url = url
        #: Attestation bundles (serial chains) go out on this link: always over TLS, on ws:// only if allowed.
        self.carries_bundles = plaintext_bundles or url.startswith("wss://")
        self._auth_nonce = ""
        self._signer = signer
        self._receiver = receiver
        self._backoff = backoff or Backoff()
        self._open_timeout_s = open_timeout_s
        self._handshake_timeout_s = handshake_timeout_s
        self._max_message_bytes = max_message_bytes
        self._ws: ClientConnection | None = None
        self._send_lock = asyncio.Lock()
        self._state = LinkState.IDLE
        self._peer: str | None = None
        self._connected_since_ms: int | None = None
        self._connects = 0
        self._last_error: str | None = None
        self._handshakes = 0  # sessions that got past their handshake (_mark_up)
        self._ready = asyncio.Event()

    # ------------------------------------------------------------------ status

    @property
    def state(self) -> LinkState:
        return self._state

    @property
    def connected(self) -> bool:
        return self._state is LinkState.CONNECTED and self._ws is not None

    @property
    def connects(self) -> int:
        return self._connects

    def status(self) -> LinkStatus:
        return LinkStatus(name=self.name, url=self.url, state=self._state, peer_hotkey=self._peer,
                          connected_since_ms=self._connected_since_ms, connects=self._connects,
                          last_error=self._last_error)

    async def wait_connected(self, timeout_s: float) -> None:
        """Wait until the link finished a handshake (tests and readiness)."""
        async with asyncio.timeout(timeout_s):
            await self._ready.wait()

    # ------------------------------------------------------------------ run loop

    async def run(self) -> None:
        """Dial, serve, back off, repeat, until cancelled."""
        try:
            while True:
                await self._dial_once()
                self._state = LinkState.BACKOFF
                delay = self._backoff.next_delay()
                log.info("%s reconnecting in %.2f s", self.name, delay,
                         extra={"event": "link_backoff", "link": self.name, "reason": self._last_error})
                await asyncio.sleep(delay)
        finally:
            self._state = LinkState.STOPPED
            self._ready.clear()

    async def _receiver_hotkey(self) -> str:
        receiver = self._receiver
        return receiver if isinstance(receiver, str) else await receiver()

    async def _dial_once(self) -> None:
        self._state = LinkState.CONNECTING
        handshakes = self._handshakes
        flooded = False
        try:
            receiver = await self._receiver_hotkey()
            headers = websocket_headers(self._signer, self.url, receiver_ss58=receiver)
            self._auth_nonce = headers[NONCE_HEADER]
            async with connect(self.url, additional_headers=headers, open_timeout=self._open_timeout_s,
                               max_size=self._max_message_bytes, ping_interval=20, ping_timeout=20,
                               close_timeout=2) as ws:
                self._ws = ws
                self._peer = receiver
                self._connects += 1
                try:
                    await self._session(ws)
                finally:
                    self._mark_down()
        except asyncio.CancelledError:
            raise
        except ConnectionClosed as exc:
            self._last_error = f"closed ({exc.rcvd.code if exc.rcvd else 'no close frame'})"
        except (OSError, TimeoutError, InvalidHandshake, InvalidURI, LinkError, ValueError, httpx.HTTPError) as exc:
            self._last_error = f"{type(exc).__name__}: {str(exc)[:160]}"
            flooded = isinstance(exc, LinkFlooded)
        except Exception as exc:  # a bug in a handler must not kill the link forever
            log.exception("%s session crashed", self.name, extra={"event": "link_error", "link": self.name})
            self._last_error = type(exc).__name__
        if self._handshakes > handshakes and not flooded:
            self._backoff.reset()
        log.info("%s down: %s", self.name, self._last_error, extra={"event": "link_down", "link": self.name})

    def _mark_up(self) -> None:
        """Subclasses call this once the handshake (Hello/Welcome) succeeded."""
        self._state = LinkState.CONNECTED
        self._connected_since_ms = time.time_ns() // 1_000_000
        self._last_error = None
        self._handshakes += 1
        self._ready.set()
        log.info("%s connected", self.name, extra={"event": "link_up", "link": self.name})

    def _mark_down(self) -> None:
        self._ws = None
        self._connected_since_ms = None
        self._ready.clear()
        if self._state is LinkState.CONNECTED:
            self._state = LinkState.CONNECTING

    @abc.abstractmethod
    async def _session(self, ws: ClientConnection) -> None:
        """Handshake and serve one connection; return or raise when it ends."""

    # ------------------------------------------------------------------ sending

    async def _send_text(self, ws: ClientConnection, model: WireModel) -> None:
        async with self._send_lock:
            await ws.send(model.model_dump_json())

    async def send(self, model: WireModel) -> bool:
        """Send one message if the link is up (after its handshake); False if it is not or the send failed."""
        ws = self._ws
        if ws is None or self._state is not LinkState.CONNECTED:
            return False
        try:
            await self._send_text(ws, model)
        except ConnectionClosed:
            return False
        return True

    async def send_bytes(self, data: bytes) -> bool:
        ws = self._ws
        if ws is None or self._state is not LinkState.CONNECTED:
            return False
        try:
            async with self._send_lock:
                await ws.send(data)
        except ConnectionClosed:
            return False
        return True

    async def _recv_json(self, ws: ClientConnection, adapter: TypeAdapter[Any], timeout_s: float | None = None) -> Any:
        """Next text message parsed with ``adapter`` (binary messages are ignored)."""
        while True:
            if timeout_s is None:
                raw = await ws.recv()
            else:
                async with asyncio.timeout(timeout_s):
                    raw = await ws.recv()
            if isinstance(raw, bytes):
                log.debug("%s ignoring a binary message", self.name)
                continue
            return adapter.validate_json(raw)


async def first_completed(*coros: Awaitable[Any]) -> None:
    """Run ``coros`` concurrently until the first one finishes; cancel the rest, then re-raise the first one's
    exception (if any). Unlike a TaskGroup this keeps exception types plain (no ``ExceptionGroup``)."""
    tasks = [asyncio.ensure_future(c) for c in coros]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    for task in tasks:
        if task in done and not task.cancelled() and task.exception() is not None:
            raise task.exception()  # type: ignore[misc]


class TaskSet:
    """Tracked background tasks: failures are logged, :meth:`cancel_all` cancels and awaits every task."""

    def __init__(self, name: str) -> None:
        self._name = name
        self._tasks: set[asyncio.Task[Any]] = set()

    def spawn(self, coro: Awaitable[Any], name: str | None = None) -> asyncio.Task[Any]:
        task = asyncio.ensure_future(coro)
        if name:
            task.set_name(name)
        self._tasks.add(task)
        task.add_done_callback(self._done)
        return task

    def spawn_supervised(self, factory: Callable[[], Awaitable[Any]], name: str) -> asyncio.Task[Any]:
        """Run the long-lived loop ``factory()``: when it fails it is logged and started again after a backoff
        (1 s doubling to 60 s, jittered); it stops only by returning or being cancelled."""
        return self.spawn(self._supervise(factory, name), name=name)

    async def _supervise(self, factory: Callable[[], Awaitable[Any]], name: str) -> None:
        backoff = Backoff(base_s=1.0, cap_s=60.0)
        while True:
            try:
                await factory()
                return
            except asyncio.CancelledError:
                raise
            except Exception:
                delay = backoff.next_delay()
                log.exception("%s loop %s crashed, restarting in %.1f s", self._name, name, delay,
                              extra={"event": "loop_crashed", "loop": name})
                await asyncio.sleep(delay)

    def _done(self, task: asyncio.Task[Any]) -> None:
        self._tasks.discard(task)
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            log.error("%s task %s failed: %r", self._name, task.get_name(), exc, exc_info=exc,
                      extra={"event": "task_failed"})

    def __len__(self) -> int:
        return len(self._tasks)

    async def cancel_all(self) -> None:
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
