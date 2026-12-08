"""Leases on the host side (docs/ARCHITECTURE.md §8, D7, ``protocol/hub.py``).

Per lease: ``start_session`` on the phone gives the START receipt (sent in ``LeaseReady``); every
``receipt_interval`` the phone signs a TICK receipt (``ReceiptPush``); renter actions run with the gateway's
per-command deadline; the lease ends on ``LeaseStop``, on expiry (``expires_ms`` + grace on the estimated gateway
clock), when the phone reboots (new ``boot_id``) or is lost. Ending yields the phone's END receipt (or None when
the phone cannot sign) in ``LeaseEnded``.

Ticks: each tick asks the phone for the receipt with the next seq. The phone issues it, or sends the last one again
if it had already signed it (an answer lost on the way), so a retry never leaves a gap in the receipts. A failed
tick is retried every ``interval / 20`` (at most 2 s) until 1.25 intervals after the last receipt, which keeps the
next receipt within the 1.5 intervals the gateway accepts; then the normal schedule resumes. Before the END
receipt, a tick whose outcome is unknown is fetched, so the END receipt follows it without a gap.

Ticks are scheduled from the last receipt, not from when the tick loop started: the store keeps each lease's last
receipt time (its ``t_ms``), so a lease adopted after a host restart ticks as soon as its last receipt is about an
interval old, and a receipt the phone sends again (one signed before the restart, or before a lost answer) is dated
by its ``t_ms``, read against the gateway clock (which the phone's clock must follow within the skew tolerance).
Ticking early costs nothing: the gateway only bounds the gap between receipts from above.

Starts: a phone gets less time to start a session than the gateway waits for ``LeaseReady``
(:attr:`spare.config.Timing.provision_timeout_s`). A ``LeaseStop`` that arrives while the phone is still starting
the session ends it as soon as it started; the gateway is answered with ``LeaseFailed``.

Durability: the lease row and every ``LeaseReady``/``ReceiptPush``/``LeaseEnded`` go to SQLite in the same
transaction (:class:`~spare.miner.store.MinerStore`) before they are sent, so a host restart or a dropped hub
socket loses nothing: the hub client drains the outbox and deletes entries once the gateway has them.

On restart (:meth:`SessionManager.restore`) a lease whose phone still runs its session on the same boot is
resumed when the transport adopts it (``PhoneTransport.resume_session(lease_id)``); otherwise the host ends it
cleanly with the phone's END receipt (``HOST_ERROR``). A lease whose phone rebooted or vanished meanwhile ends
``DEVICE_LOST`` without an END receipt.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from ..phones.agent_client import AgentClientError, AgentError
from ..phones.imaging import ImageError, jpeg_to_jpeg
from ..phones.transport import PhoneError
from ..protocol.agent import ERR_NO_SESSION
from ..protocol.common import WireModel, b64d, b64e
from ..protocol.hub import (
    MAX_HOST_MESSAGE_BYTES,
    ActionCommand,
    ActionDone,
    LeaseEnded,
    LeaseExpiry,
    LeaseFailed,
    LeaseReady,
    LeaseStart,
    LeaseStop,
    OpenLease,
    ReceiptPush,
    StreamControl,
    encode_frame,
)
from ..protocol.leases import ActionError, ActionResult, EndReason
from ..protocol.receipts import Receipt, ReceiptKind
from .clock import GatewayClock
from .fleet import Fleet, ManagedPhone, PhoneEvent, PhoneEventKind, PhoneState
from .link import TaskSet
from .metrics import MinerMetrics
from .store import LeaseRow, LeaseState, MinerStore

log = logging.getLogger(__name__)

#: Extra time a transport gets beyond the gateway's deadline before the host gives up on it.
ACTION_GRACE_S = 1.0
#: The largest ActionDone a host sends: the hub closes a socket on any message over MAX_HOST_MESSAGE_BYTES, which
#: would cut off every phone and lease on it, and a screenshot of up to 4096 px at quality 95 can be larger.
ACTION_DONE_MAX_BYTES = MAX_HOST_MESSAGE_BYTES - 64 * 1024
#: How an oversized screenshot is encoded again until it fits: (divisor of its longest side, JPEG quality).
SHRINK_STEPS = ((1, 60), (1, 40), (2, 40), (4, 40), (8, 40))
#: A failed tick is retried until this many receipt intervals after the last receipt (the gateway accepts 1.5).
TICK_RETRY_WINDOW = 1.25
TICK_RETRY_MAX_S = 2.0  # retry delay: interval / TICK_RETRY_DIVISOR, at most this
TICK_RETRY_DIVISOR = 20
#: A tick dated from a receipt's ``t_ms`` comes this share of an interval early (at most the clock skew tolerance).
TICK_SKEW_SHARE = 0.25
FRAME_MAX_SIZE = 720
FRAME_QUALITY = 60
MAX_ERROR_CHARS = 500


class HubSink(Protocol):
    """Where the session manager's messages go (the hub client)."""

    async def send(self, model: WireModel) -> bool:
        """Send now if connected (responses: LeaseFailed, ActionDone)."""
        ...

    async def send_bytes(self, data: bytes) -> bool:
        """Send a binary frame now if connected."""
        ...

    def outbox_changed(self) -> None:
        """New durable messages are waiting in the store."""
        ...


class _NullSink:
    async def send(self, model: WireModel) -> bool:
        return False

    async def send_bytes(self, data: bytes) -> bool:
        return False

    def outbox_changed(self) -> None:
        return None


@dataclass
class _Lease:
    lease_id: str
    device_pub: str
    gateway_nonce: str
    expires_ms: int
    boot_id: str
    phone: ManagedPhone
    last_seq: int
    served_ms: int
    ending: bool = False
    tick_pending: bool = False  # a tick was asked for and its receipt is not recorded (the phone may have signed it)
    tick_task: asyncio.Task[None] | None = None
    stream_task: asyncio.Task[None] | None = None
    stream_fps: int = 0
    action_tasks: set[asyncio.Task[ActionResult]] = field(default_factory=set)


@dataclass(frozen=True)
class LeaseView:
    """A running lease for the status page."""

    lease_id: str
    device_pub: str
    last_seq: int
    served_ms: int
    expires_ms: int
    streaming: bool


class SessionError(RuntimeError):
    """A lease could not be started (the message is sent to the gateway in ``LeaseFailed``)."""


class _SessionGone(Exception):
    """The phone has no open session for the lease (it rebooted or ended it)."""


class SessionManager:
    """Runs every lease of the host."""

    def __init__(self, fleet: Fleet, store: MinerStore, *, miner_hotkey: str, clock: GatewayClock,
                 receipt_interval_s: float, expiry_grace_ms: int, skew_tolerance_ms: int = 0,
                 start_timeout_s: float = 60.0, end_timeout_s: float = 60.0, tick_timeout_s: float = 10.0,
                 metrics: MinerMetrics | None = None) -> None:
        if receipt_interval_s <= 0:
            raise ValueError("receipt_interval_s must be > 0")
        self._fleet = fleet
        self._store = store
        self._hotkey = miner_hotkey
        self._clock = clock
        self._interval_s = receipt_interval_s
        self._grace_ms = expiry_grace_ms
        self._skew_s = max(0, skew_tolerance_ms) / 1000
        self._start_timeout_s = start_timeout_s
        self._end_timeout_s = end_timeout_s
        self._tick_timeout_s = tick_timeout_s
        self._metrics = metrics or MinerMetrics()
        self._sink: HubSink = _NullSink()
        self._leases: dict[str, _Lease] = {}
        self._starting: dict[str, EndReason | None] = {}  # starting leases -> the stop that came meanwhile
        self._tasks = TaskSet("sessions")
        self._ending: dict[str, asyncio.Task[None]] = {}
        fleet.add_listener(self._on_phone_event)

    # ------------------------------------------------------------------ wiring and views

    def set_sink(self, sink: HubSink) -> None:
        self._sink = sink

    def set_receipt_interval(self, interval_ms: int) -> None:
        """The gateway's receipt interval (from ``Welcome``) replaces the configured one for new ticks."""
        if interval_ms > 0:
            self._interval_s = interval_ms / 1000

    def set_expiry_grace(self, grace_ms: int) -> None:
        if grace_ms > 0:
            self._grace_ms = grace_ms

    @property
    def receipt_interval_s(self) -> float:
        return self._interval_s

    def views(self) -> list[LeaseView]:
        return [LeaseView(lease.lease_id, lease.device_pub, lease.last_seq, lease.served_ms, lease.expires_ms,
                          lease.stream_task is not None) for lease in self._leases.values()]

    def is_open(self, lease_id: str) -> bool:
        return lease_id in self._leases

    async def hello_leases(self) -> list[OpenLease]:
        """Leases for ``Hello.open_leases``: running ones and ended ones whose ``LeaseEnded`` is not yet
        acknowledged (so the gateway keeps them until it has the END receipt)."""
        rows = await self._store.leases()
        return [OpenLease(lease_id=r.lease_id, device_pub=r.device_pub, last_seq=r.last_seq, served_ms=r.served_ms)
                for r in rows][:512]

    # ------------------------------------------------------------------ restart

    async def restore(self) -> None:
        """Take over the leases persisted by a previous run of the host (call after the fleet started)."""
        for row in await self._store.leases(LeaseState.OPEN):
            phone = self._fleet.by_pub(row.device_pub)
            health = phone.health if phone is not None else None
            if phone is None or not phone.online or health is None:
                await self._end_orphan(row, EndReason.DEVICE_LOST, None, "phone is not available after restart")
                continue
            if health.boot_id != row.boot_id or health.open_lease_id != row.lease_id:
                await self._end_orphan(row, EndReason.DEVICE_LOST, None, "session did not survive")
                continue
            lease = _Lease(row.lease_id, row.device_pub, row.gateway_nonce, row.expires_ms, row.boot_id, phone,
                           row.last_seq, row.served_ms,
                           tick_pending=True)  # the previous run may have died after the phone signed a tick
            if await self._adopt(phone, row.lease_id):
                self._register(lease, row.last_t_ms)
                await self._fleet.set_lease(phone, lease.lease_id)
                log.info("lease resumed", extra={"event": "lease_resumed", "lease_id": row.lease_id})
            else:
                self._leases[lease.lease_id] = lease
                await self._fleet.set_lease(phone, lease.lease_id)
                await self._finish(lease, EndReason.HOST_ERROR, call_phone=True)
        self._metrics.open_leases.set(len(self._leases))

    @staticmethod
    async def _adopt(phone: ManagedPhone, lease_id: str) -> bool:
        try:
            return bool(await phone.transport.resume_session(lease_id))
        except (PhoneError, AgentClientError, OSError) as exc:
            log.warning("could not resume a session: %s", type(exc).__name__, extra={"lease_id": lease_id})
            return False

    async def _end_orphan(self, row: LeaseRow, reason: EndReason, receipt: Receipt | None, why: str) -> None:
        last_seq = receipt.body.seq if receipt else row.last_seq
        served = receipt.body.served_ms if receipt else row.served_ms
        msg = LeaseEnded(lease_id=row.lease_id, reason=reason, last_seq=last_seq, end_receipt=receipt)
        await self._store.end_lease(row.lease_id, reason.value, last_seq, served, msg.model_dump_json())
        self._metrics.leases_ended.inc(reason=reason.value)
        log.warning("lease ended after restart: %s", why, extra={"event": "lease_ended", "lease_id": row.lease_id,
                                                                  "reason": reason.value})
        self._sink.outbox_changed()

    async def reconcile(self, gateway_open: set[str]) -> list[str]:
        """Apply the gateway's view after ``Welcome``: end (without telling the gateway) every running session
        it does not know, and drop buffered messages of leases it no longer has. Returns the dropped lease ids.

        The sessions are ended on their phones in the background: ending one can take the whole end timeout on a
        slow or unreachable phone, and the hub link must answer the gateway's pings meanwhile (a host that stayed
        silent for the reconciliation was dropped as ``no_pong`` and reconnected in a loop)."""
        dropped: list[str] = []
        ending: set[str] = set()
        for lease in list(self._leases.values()):
            if lease.lease_id not in gateway_open:
                log.warning("gateway does not know a running lease, ending it", extra={
                    "event": "lease_reconciled", "lease_id": lease.lease_id})
                for task in (lease.tick_task, lease.stream_task, *lease.action_tasks):
                    if task is not None:
                        task.cancel()  # nothing more is produced for the gateway; _finish awaits them
                if lease.lease_id not in self._ending:
                    self._ending[lease.lease_id] = self._tasks.spawn(
                        self._finish(lease, EndReason.HOST_ERROR, call_phone=True, notify=False),
                        name=f"end-{lease.lease_id}")
                ending.add(lease.lease_id)
                dropped.append(lease.lease_id)
        for row in await self._store.leases():
            if row.lease_id not in gateway_open and row.lease_id not in self._leases:
                dropped.append(row.lease_id)
        await self._store.drop_outbox(set(dropped))
        for lease_id in set(dropped) - ending:  # a lease that is still ending is forgotten when its ending is done
            await self._store.forget_lease(lease_id)
        return sorted(set(dropped))

    # ------------------------------------------------------------------ gateway commands

    async def handle_start(self, msg: LeaseStart) -> None:
        """Start a session on the phone and buffer ``LeaseReady``; answers ``LeaseFailed`` on failure."""
        lease_id = msg.lease_id
        if lease_id in self._leases or lease_id in self._starting or await self._store.lease(lease_id) is not None:
            log.info("duplicate lease start ignored", extra={"event": "lease_duplicate", "lease_id": lease_id})
            return
        self._starting[lease_id] = None
        try:
            await self._start(msg)
        except SessionError as exc:
            self._metrics.leases_failed.inc()
            log.warning("lease start failed: %s", exc, extra={"event": "lease_failed", "lease_id": lease_id,
                                                               "device_pub": msg.device_pub})
            await self._sink.send(LeaseFailed(lease_id=lease_id, error=str(exc)[:MAX_ERROR_CHARS]))
            return
        finally:
            stop = self._starting.pop(lease_id, None)
        if stop is not None:  # stopped after the phone started but before the lease was registered
            await self.end(lease_id, stop)

    async def _start(self, msg: LeaseStart) -> None:
        phone = self._fleet.by_pub(msg.device_pub)
        if phone is None or not phone.enrolled:
            raise SessionError("unknown device")
        if phone.state is not PhoneState.READY:
            raise SessionError("device offline")
        if msg.expires_ms + self._grace_ms <= self._clock.gateway_ms():
            raise SessionError("lease already expired")
        async with phone.action_lock:
            if phone.lease_id is not None:
                raise SessionError("device busy")
            try:
                async with asyncio.timeout(self._start_timeout_s):
                    receipt = await phone.transport.start_session(msg.lease_id, msg.gateway_nonce, self._hotkey)
            except AgentError as exc:
                raise SessionError(f"phone refused the session: {exc.code}") from None
            except (PhoneError, AgentClientError, OSError, TimeoutError) as exc:
                raise SessionError(f"phone error: {type(exc).__name__}") from None
            problem = _receipt_problem(receipt, msg.lease_id, msg.device_pub, self._hotkey, ReceiptKind.START, 0)
            if problem is not None:
                await self._end_quietly(phone, msg.lease_id)
                raise SessionError(f"phone returned a bad start receipt: {problem}")
            if self._starting.get(msg.lease_id) is not None:
                await self._end_quietly(phone, msg.lease_id)
                raise SessionError("the gateway stopped the lease while the phone was starting it")
            lease = _Lease(msg.lease_id, msg.device_pub, msg.gateway_nonce, msg.expires_ms, phone.boot_id, phone,
                           last_seq=0, served_ms=receipt.body.served_ms)
            assert phone.spec is not None  # enrolled
            ready = LeaseReady(lease_id=msg.lease_id, device_pub=msg.device_pub, screen=phone.spec.screen,
                               start_receipt=receipt)
            row = LeaseRow(lease_id=msg.lease_id, device_pub=msg.device_pub, gateway_nonce=msg.gateway_nonce,
                           expires_ms=msg.expires_ms, boot_id=phone.boot_id, state=LeaseState.OPEN, last_seq=0,
                           served_ms=receipt.body.served_ms, end_reason=None, started_ms=_wall_ms(),
                           last_t_ms=receipt.body.t_ms)
            try:
                await asyncio.shield(self._store.start_lease(row, ready.model_dump_json()))
            except Exception as exc:
                await self._end_quietly(phone, msg.lease_id)
                raise SessionError(f"host storage error: {type(exc).__name__}") from exc
            await self._fleet.set_lease(phone, msg.lease_id)
            self._register(lease, receipt.body.t_ms)
        self._metrics.leases_started.inc()
        self._metrics.receipts.inc(kind="start")
        log.info("lease started", extra={"event": "lease_started", "lease_id": msg.lease_id,
                                         "device_pub": msg.device_pub})
        self._sink.outbox_changed()

    async def _end_quietly(self, phone: ManagedPhone, lease_id: str) -> None:
        try:
            async with asyncio.timeout(self._end_timeout_s):
                await phone.transport.end_session(lease_id)
        except (PhoneError, AgentClientError, OSError, TimeoutError):
            log.warning("could not end a failed session", extra={"lease_id": lease_id})

    def _register(self, lease: _Lease, last_t_ms: int) -> None:
        """Run ``lease``, whose last receipt (START or TICK) has ``t_ms`` ``last_t_ms``."""
        self._leases[lease.lease_id] = lease
        lease.tick_task = self._tasks.spawn(self._tick_loop(lease, last_t_ms), name=f"tick-{lease.lease_id}")
        self._metrics.open_leases.set(len(self._leases))

    async def handle_expiry(self, msg: LeaseExpiry) -> None:
        lease = self._leases.get(msg.lease_id)
        if lease is None:
            return
        lease.expires_ms = msg.expires_ms
        await self._store.set_expiry(msg.lease_id, msg.expires_ms)
        log.info("lease extended", extra={"event": "lease_extended", "lease_id": msg.lease_id})

    async def handle_stop(self, msg: LeaseStop) -> None:
        lease = self._leases.get(msg.lease_id)
        if lease is not None:
            await self.end(lease.lease_id, msg.reason)
        elif msg.lease_id in self._starting:
            self._starting[msg.lease_id] = msg.reason  # ended as soon as the phone has started it
            log.info("stop for a lease that is still starting", extra={"event": "lease_stop_starting",
                                                                       "lease_id": msg.lease_id})
        else:
            log.info("stop for a lease that is not running", extra={"event": "lease_stop_unknown",
                                                                    "lease_id": msg.lease_id})

    async def handle_action(self, cmd: ActionCommand) -> ActionDone:
        """Run one renter action within ``cmd.timeout_ms`` and return the ``ActionDone`` to send."""
        started = time.monotonic()
        lease = self._leases.get(cmd.lease_id)
        if lease is None or lease.ending:
            result = _failed(cmd, started, ActionError.NOT_IN_SESSION, "no such lease on this host")
        else:
            task: asyncio.Task[ActionResult] = asyncio.create_task(self._perform(lease, cmd, started))
            lease.action_tasks.add(task)
            task.add_done_callback(lease.action_tasks.discard)
            await asyncio.wait({task})
            if task.cancelled():
                result = _failed(cmd, started, ActionError.NOT_IN_SESSION, "the lease ended")
            else:
                result = task.result()
        done = ActionDone(req_id=cmd.req_id, lease_id=cmd.lease_id, result=result)
        if _wire_bytes(done) > ACTION_DONE_MAX_BYTES:
            done = await asyncio.to_thread(_fit_for_hub, done, cmd, started)
        self._metrics.actions.inc(action=cmd.action.action.value, ok=str(done.result.ok).lower())
        return done

    async def _perform(self, lease: _Lease, cmd: ActionCommand, started: float) -> ActionResult:
        timeout_s = cmd.timeout_ms / 1000
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_s
        lock = lease.phone.action_lock
        try:
            async with asyncio.timeout(timeout_s):
                await lock.acquire()
        except TimeoutError:
            return _failed(cmd, started, ActionError.TIMEOUT, "phone busy until the deadline")
        try:
            if lease.ending or lease.lease_id not in self._leases:
                return _failed(cmd, started, ActionError.NOT_IN_SESSION, "the lease ended")
            remaining = max(0.001, deadline - loop.time())
            async with asyncio.timeout(remaining + ACTION_GRACE_S):
                return await lease.phone.transport.perform(cmd.action, timeout_s=remaining)
        except TimeoutError:
            return _failed(cmd, started, ActionError.TIMEOUT, f"no result within {timeout_s:g} s")
        except (PhoneError, AgentClientError, OSError) as exc:
            return _failed(cmd, started, ActionError.DEVICE_ERROR, f"phone error: {type(exc).__name__}")
        finally:
            lock.release()

    async def handle_stream(self, msg: StreamControl) -> None:
        lease = self._leases.get(msg.lease_id)
        if lease is None or lease.ending:
            return
        await _cancel(lease.stream_task)
        lease.stream_task = None
        lease.stream_fps = 0
        if msg.enabled:
            lease.stream_fps = msg.fps
            lease.stream_task = self._tasks.spawn(self._stream_loop(lease, msg.fps), name=f"frames-{lease.lease_id}")
        log.info("stream %s", "on" if msg.enabled else "off", extra={"event": "stream_control",
                                                                     "lease_id": msg.lease_id})

    # ------------------------------------------------------------------ loops

    async def _tick_loop(self, lease: _Lease, last_t_ms: int) -> None:
        loop = asyncio.get_running_loop()
        retry_s = min(TICK_RETRY_MAX_S, self._interval_s / TICK_RETRY_DIVISOR)
        last_receipt = self._signed_at(last_t_ms)  # loop time; long ago for a lease adopted after a host restart
        next_at = self._due(last_receipt)
        while True:
            await asyncio.sleep(max(0.0, next_at - loop.time()))
            if self._clock.gateway_ms() >= lease.expires_ms + self._grace_ms:
                log.info("lease expired on the host", extra={"event": "lease_expired", "lease_id": lease.lease_id})
                self._spawn_end(lease, EndReason.EXPIRED)
                return
            retry_until = last_receipt + TICK_RETRY_WINDOW * self._interval_s
            receipt: Receipt | None = None
            while True:  # the first attempt is always made, also when the window has passed
                resent = lease.tick_pending  # the phone may answer with a receipt it signed before this attempt
                try:
                    receipt = await self._tick(lease)
                except _SessionGone:
                    log.warning("phone lost the session", extra={"event": "session_lost", "lease_id": lease.lease_id})
                    self._spawn_end(lease, EndReason.DEVICE_LOST)
                    return
                if receipt is not None or loop.time() + retry_s >= retry_until:
                    break  # recorded, or it can no longer follow the last receipt in time: back to the schedule
                await asyncio.sleep(retry_s)
            next_at = max(next_at + self._interval_s, loop.time() + self._interval_s / 2)
            if receipt is not None and resent:  # dated by its t_ms: one signed long ago brings the next tick forward
                last_receipt = self._signed_at(receipt.body.t_ms)
                next_at = min(next_at, self._due(last_receipt))
            elif receipt is not None:
                last_receipt = loop.time()

    def _signed_at(self, t_ms: int) -> float:
        """Loop time at which a receipt with ``t_ms`` (phone clock) was signed: its age read against the estimated
        gateway clock (the host's own until the first Welcome), never in the future."""
        age_s = max(0, self._clock.gateway_ms() - t_ms) / 1000
        return asyncio.get_running_loop().time() - age_s

    def _due(self, last_receipt: float) -> float:
        """When the tick after a receipt signed at loop time ``last_receipt`` is due: an interval later, early by a
        margin for clock skew (a quarter interval, at most the skew tolerance), and never in the past."""
        margin_s = min(self._interval_s * TICK_SKEW_SHARE, self._skew_s)
        return max(asyncio.get_running_loop().time(), last_receipt + self._interval_s - margin_s)

    async def _tick(self, lease: _Lease) -> Receipt | None:
        """Ask the phone for the next TICK receipt and record it. None if that failed (retry with the same seq).

        Raises:
            _SessionGone: the phone has no such session (rebooted, or ended it).
        """
        lease.tick_pending = True
        try:
            async with asyncio.timeout(self._tick_timeout_s):
                receipt = await lease.phone.transport.tick(lease.lease_id, lease.last_seq + 1)
        except AgentError as exc:
            if exc.code == ERR_NO_SESSION:
                raise _SessionGone from None
            log.warning("tick refused: %s", exc.code, extra={"event": "tick_failed", "lease_id": lease.lease_id})
            return None
        except (PhoneError, AgentClientError, OSError, TimeoutError) as exc:
            log.warning("tick failed: %s", type(exc).__name__, extra={"event": "tick_failed",
                                                                     "lease_id": lease.lease_id})
            return None
        return await self._record_tick(lease, receipt)

    async def _record_tick(self, lease: _Lease, receipt: Receipt) -> Receipt | None:
        problem = _receipt_problem(receipt, lease.lease_id, lease.device_pub, self._hotkey, ReceiptKind.TICK,
                                   lease.last_seq + 1)
        if problem is not None:
            log.error("phone returned a bad tick receipt: %s", problem, extra={"event": "bad_receipt",
                                                                                "lease_id": lease.lease_id})
            return None
        push = ReceiptPush(lease_id=lease.lease_id, receipt=receipt)
        # Shielded: the phone already advanced its seq, so losing this write to a cancellation would leave a gap.
        await asyncio.shield(self._store.record_receipt(lease.lease_id, receipt.body.seq, receipt.body.served_ms,
                                                        receipt.body.t_ms, push.model_dump_json()))
        lease.last_seq, lease.served_ms = receipt.body.seq, receipt.body.served_ms
        lease.tick_pending = False
        self._metrics.receipts.inc(kind="tick")
        self._sink.outbox_changed()
        return receipt

    async def _stream_loop(self, lease: _Lease, fps: int) -> None:
        loop = asyncio.get_running_loop()
        period = 1.0 / fps
        while True:
            began = loop.time()
            try:
                async with asyncio.timeout(max(2.0, 3 * period)):
                    jpeg = await lease.phone.transport.frame(FRAME_MAX_SIZE, FRAME_QUALITY)
            except (PhoneError, AgentClientError, OSError, TimeoutError) as exc:
                log.debug("frame failed: %s", type(exc).__name__)
            else:
                if await self._sink.send_bytes(encode_frame(lease.lease_id, self._clock.gateway_ms(), jpeg)):
                    self._metrics.frames.inc()
            await asyncio.sleep(max(0.0, period - (loop.time() - began)))

    # ------------------------------------------------------------------ ending

    def _spawn_end(self, lease: _Lease, reason: EndReason, *, call_phone: bool = True) -> None:
        if lease.lease_id not in self._ending:
            self._ending[lease.lease_id] = self._tasks.spawn(self._finish(lease, reason, call_phone=call_phone),
                                                             name=f"end-{lease.lease_id}")

    async def end(self, lease_id: str, reason: EndReason, *, call_phone: bool = True) -> None:
        """End a running lease (idempotent; concurrent callers wait for the same ending)."""
        lease = self._leases.get(lease_id)
        if lease is None:
            pending = self._ending.get(lease_id)
            if pending is not None:
                await asyncio.shield(pending)
            return
        self._spawn_end(lease, reason, call_phone=call_phone)
        await asyncio.shield(self._ending[lease_id])

    async def _finish(self, lease: _Lease, reason: EndReason, *, call_phone: bool, notify: bool = True) -> None:
        if lease.ending:
            return
        lease.ending = True
        try:
            current = asyncio.current_task()
            for task in (lease.tick_task, lease.stream_task, *lease.action_tasks):
                if task is not None and task is not current:
                    await _cancel(task)
            receipt = await self._end_on_phone(lease) if call_phone else None
            last_seq = receipt.body.seq if receipt else lease.last_seq
            served = receipt.body.served_ms if receipt else lease.served_ms
            if notify:
                msg = LeaseEnded(lease_id=lease.lease_id, reason=reason, last_seq=last_seq, end_receipt=receipt)
                await asyncio.shield(self._store.end_lease(lease.lease_id, reason.value, last_seq, served,
                                                           msg.model_dump_json()))
            else:
                await self._store.forget_lease(lease.lease_id)
            self._leases.pop(lease.lease_id, None)
            if lease.phone.lease_id == lease.lease_id:
                await self._fleet.set_lease(lease.phone, None)
            self._metrics.leases_ended.inc(reason=reason.value)
            self._metrics.open_leases.set(len(self._leases))
            if receipt is not None:
                self._metrics.receipts.inc(kind="end")
            log.info("lease ended", extra={"event": "lease_ended", "lease_id": lease.lease_id,
                                           "reason": reason.value, "end_receipt": receipt is not None})
            if notify:
                self._sink.outbox_changed()
        finally:
            self._ending.pop(lease.lease_id, None)

    async def _end_on_phone(self, lease: _Lease) -> Receipt | None:
        phone = lease.phone
        if lease.tick_pending:  # the phone may have signed a tick the host never got: the END receipt follows it
            with contextlib.suppress(_SessionGone):
                await self._tick(lease)
        try:
            async with asyncio.timeout(self._end_timeout_s):
                async with phone.action_lock:
                    receipt = await phone.transport.end_session(lease.lease_id)
        except AgentError as exc:
            log.warning("phone refused to end the session: %s", exc.code, extra={"lease_id": lease.lease_id})
            return None
        except (PhoneError, AgentClientError, OSError, TimeoutError) as exc:
            log.warning("could not end the session: %s", type(exc).__name__, extra={"lease_id": lease.lease_id})
            return None
        if receipt is None:
            return None
        problem = _receipt_problem(receipt, lease.lease_id, lease.device_pub, self._hotkey, ReceiptKind.END, None)
        if problem is None and receipt.body.seq <= lease.last_seq:
            problem = "seq went back"
        if problem is not None:
            log.error("phone returned a bad end receipt: %s", problem,
                      extra={"event": "bad_receipt", "lease_id": lease.lease_id})
            return None
        return receipt

    async def _on_phone_event(self, event: PhoneEvent) -> None:
        if event.kind not in (PhoneEventKind.REBOOTED, PhoneEventKind.LOST):
            return
        for lease in list(self._leases.values()):
            if lease.phone is event.phone:
                # After a reboot the phone answers end_session with no_session (no receipt); a lost phone is not
                # asked at all.
                self._spawn_end(lease, EndReason.DEVICE_LOST, call_phone=event.kind is PhoneEventKind.REBOOTED)

    async def close(self) -> None:
        """Stop every loop. Running sessions stay open on the phones and in the store, for the next run."""
        await self._tasks.cancel_all()
        self._leases.clear()
        self._ending.clear()
        self._metrics.open_leases.set(0)


def _receipt_problem(receipt: Receipt, lease_id: str, device_pub: str, hotkey: str, kind: ReceiptKind,
                     seq: int | None) -> str | None:
    body = receipt.body
    if body.lease_id != lease_id:
        return "lease_id"
    if body.device_pub != device_pub:
        return "device_pub"
    if body.miner_hotkey != hotkey:
        return "miner_hotkey"
    if body.kind is not kind:
        return "kind"
    if seq is not None and body.seq != seq:
        return "seq"
    return None


def _wire_bytes(message: WireModel) -> int:
    return len(message.model_dump_json().encode())


def _fit_for_hub(done: ActionDone, cmd: ActionCommand, started: float) -> ActionDone:
    """``done`` within :data:`ACTION_DONE_MAX_BYTES`: its screenshot encoded again at a lower quality, then at a
    smaller size (the ScreenshotMeta follows the new JPEG; the screen size stays), and a result that still does not
    fit (or has no screenshot to shrink) answered as a ``device_error``."""
    result, shot = done.result, done.result.screenshot
    if result.image_jpeg_b64 is not None and shot is not None:
        try:
            jpeg = b64d(result.image_jpeg_b64)
            longest = max(shot.width, shot.height)
            for share, quality in SHRINK_STEPS:
                image = jpeg_to_jpeg(jpeg, max_size=max(1, longest // share), quality=quality)
                smaller = done.model_copy(update={"result": result.model_copy(update={
                    "image_jpeg_b64": b64e(image.data),
                    "screenshot": shot.model_copy(update={"width": image.width, "height": image.height})})})
                if _wire_bytes(smaller) <= ACTION_DONE_MAX_BYTES:
                    log.info("screenshot encoded again to fit the hub", extra={
                        "event": "screenshot_shrunk", "lease_id": cmd.lease_id, "reason": f"{share}:{quality}"})
                    return smaller
        except (ImageError, ValueError):
            pass
    log.warning("action result too large for the hub", extra={"event": "action_result_too_large",
                                                               "lease_id": cmd.lease_id})
    return done.model_copy(update={"result": _failed(cmd, started, ActionError.DEVICE_ERROR,
                                                     "the result is too large to send")})


def _failed(cmd: ActionCommand, started: float, code: ActionError, message: str) -> ActionResult:
    return ActionResult(ok=False, action=cmd.action.action, latency_ms=max(0, int((time.monotonic() - started) * 1000)),
                        error_code=code, error=message[:MAX_ERROR_CHARS])


async def _cancel(task: asyncio.Task[Any] | None) -> None:
    if task is None or task.done():
        return
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


def _wall_ms() -> int:
    return time.time_ns() // 1_000_000
