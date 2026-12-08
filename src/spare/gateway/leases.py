"""The lease broker: one :class:`LeaseService` behind REST and MCP (ARCHITECTURE §7, D7, D9).

Life of a lease:

1. ``create``: check caps, reserve ``max_minutes x price`` on one rail, pick a phone by the published allocation
   rule, persist the lease (``provisioning``), send ``LeaseStart`` and wait for ``LeaseReady`` (its START
   receipt must verify) up to the provisioning timeout. Provisioning time is never billed.
2. ``active``: actions go to the host as ``ActionCommand`` with ``timeout_ms`` from ``ACTION_TIMEOUT_MS`` or
   ``Timing.action_timeout_s``; receipts arrive every ``receipt_interval`` and each one is checked on arrival
   against the last accepted one (deduplicated on ``(lease_id, seq)``); ``extend`` grows the reservation and sends
   ``LeaseExpiry``.
3. End (release, expiry, host end, host loss after ``lease_reconnect_grace`` = ``DEVICE_LOST``): the stop time
   (never after the paid ``expires_ms``) and the reason are persisted first, then ``LeaseStop``, a wait of up to
   ``end_receipt_timeout`` for ``LeaseEnded``, then the leaf from :func:`spare.ledger.leaves.build_lease_leaf`
   (``billed_ms = min(metered, highest valid receipt served_ms)``, the full receipt walk), the charge of exactly
   the leaf amount, the released reservation and :class:`LeaseClosed`. An ending that fails (a database error) is
   retried with backoff with its first stop time and reason, and so is an ending cut short by a gateway restart.
   A card lease of an account that a dispute froze while it was open gives back the part of its charge that the
   account's card balance no longer covers, as an adjustment leaf (:func:`spare.gateway.refunds.take_back_unpaid`).

A phone is never allocated while a lease on it is unfinished, whatever the registry says (after a restart a lease
can be ending before its host is back), and a host that reconnects gets ``LeaseStop`` again for a lease that is
being ended and ``LeaseExpiry`` again for the leases it keeps (:meth:`LeaseService.after_welcome`). A host that
reports a lease the gateway no longer has open (``LeaseReady`` or ``ReceiptPush``, e.g. a session that started
after provisioning had timed out) gets ``LeaseStop`` for it, once.

Receipt watchdog: an active lease whose host is connected but from which no receipt was accepted for 2 receipt
intervals (plus the clock tolerance) is logged and counted (``spare_gateway_receipts_stalled_total``); after 3
intervals it ends ``HOST_ERROR``, billed up to its last valid receipt, so a phone that cannot sign does not keep
serving unbilled time.

A ``LeaseEnded`` is acknowledged to the host only after the lease's stop time and reason are persisted, so a gateway
restart right after it still ends the lease with the host's reason.

Leaf times: ``start_ms`` is when the gateway sent ``LeaseStart`` (the phone's START receipt is signed after
it, and never before the phone's previous lease ended), ``end_ms`` is when the gateway finalizes the lease,
``metered_ms`` is the active time from ``LeaseReady`` to the stop. ``end_ms`` is taken under
:attr:`LeaseService.ledger_lock` and is never before the start of the oldest open ledger period, so a leaf can
never land in a period that is already closed, also when the wall clock steps back.

Every lease that ends is counted on its phone for the period it ends in (the available set's ``leases``), and so
are those that ended ``provisioning_failed`` or ``host_error`` (``failures``).

Demand events (for the period headers) count requests by filter only: a renter counts as ``served`` for the
phone's demand class once the lease is active, and as ``unmet`` when it asked for a model, could pay the full
reservation, and no phone of that model was free.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import TypeAdapter, ValidationError

from ..config import Settings
from ..ledger.errors import LedgerError
from ..ledger.leaves import BuiltLeaf, Candidate, LeaseFacts, build_lease_leaf, renter_pseudonym
from ..ledger.receipts import ReceiptContext, identity_key, next_receipt_problem
from ..net.ratelimit import TokenBucket
from ..obs import METRICS
from ..protocol.common import WireModel, demand_class, new_lease_id, new_nonce_hex
from ..protocol.devices import ScreenInfo
from ..protocol.hub import (
    Hello,
    LeaseEnded,
    LeaseExpiry,
    LeaseFailed,
    LeaseReady,
    LeaseStart,
    LeaseStop,
    ReceiptPush,
    StreamControl,
)
from ..protocol.leases import (
    ACTION_TIMEOUT_MS,
    MAX_LEASE_MINUTES,
    Action,
    ActionError,
    ActionResult,
    EndReason,
    Lease,
    LeaseCreate,
    LeaseStatus,
    ScreenshotAction,
)
from ..protocol.ledger import AllocMode, LedgerLeaf, Rail
from ..protocol.receipts import Receipt, ReceiptKind
from ..protocol.renter import ErrorCode, LeaseClosed
from ..protocol.status import RejectReason
from . import refunds
from .auth import Account
from .billing import Billing
from .db import Database, LeaseRecord, Tx
from .errors import ApiError
from .hub import HOST_FAULTS, HostConnection, HostGone, Hub
from .registry import Device, DeviceFilter, Registry
from .stream import StreamHub
from .util import MS_PER_MIN, Clock, TaskSupervisor

log = logging.getLogger(__name__)

OPEN = (LeaseStatus.PROVISIONING.value, LeaseStatus.ACTIVE.value)
FAILURE_REASONS = frozenset({EndReason.PROVISIONING_FAILED, EndReason.HOST_ERROR})  # the phone's failures
ENDED_OWNERS_MAX = 10_000
ORPHANS_STOPPED_MAX = 10_000
RECEIPT_STALL_WARN = 2  # receipt intervals without an accepted receipt before a warning
RECEIPT_STALL_END = 3  # ... before the lease ends HOST_ERROR
ACTION_WAIT_MARGIN_S = 2.0
EXPIRY_TICK_S = 0.2
PROVISION_SLACK_MS = 1_000  # create() normally fails the lease first
CLOSE_RETRY_MS = 1_000  # a failed ending is retried after this, doubling up to CLOSE_RETRY_MAX_MS
CLOSE_RETRY_MAX_MS = 60_000
_RECEIPT = TypeAdapter(Receipt)

LEASES_OPEN = METRICS.gauge("spare_gateway_leases_open", "Open leases (provisioning or active).")
LEASES_ENDED = METRICS.counter("spare_gateway_leases_ended_total", "Ended leases.", ("reason",))
LEASE_CLOSE_FAILURES = METRICS.counter("spare_gateway_lease_close_failures_total",
                                       "Lease endings that failed and are retried.")
LEAF_FAILURES = METRICS.counter("spare_gateway_leaf_failures_total",
                                "Ended active leases whose leaf could not be built (they are not charged).")
RECEIPTS_REJECTED = METRICS.counter("spare_gateway_receipts_rejected_total", "Receipts refused on arrival.",
                                    ("reason",))
ACTIONS = METRICS.counter("spare_gateway_actions_total", "Device actions.", ("action", "ok"))
RECEIPTS_STALLED = METRICS.counter("spare_gateway_receipts_stalled_total",
                                   "Active leases whose receipts stopped, by what was done (warned, ended).",
                                   ("action",))


@dataclass(eq=False)
class LiveLease:
    """In-memory state of an open lease (the database holds the durable part)."""

    rec: LeaseRecord
    receipts: dict[int, Receipt] = field(default_factory=dict)  # the accepted receipts: seq 0..n-1, a valid prefix
    ready: asyncio.Event = field(default_factory=asyncio.Event)
    host_ended: asyncio.Event = field(default_factory=asyncio.Event)
    action_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    lost_since_ms: int | None = None
    failure: str | None = None
    closing: asyncio.Task[LeaseClosed] | None = None
    end_reason: EndReason | None = None  # why the lease is being ended (repeated in LeaseStop after a reconnect)
    close_failures: int = 0
    retry_at_ms: int = 0
    last_receipt_ms: int = 0  # gateway clock when a receipt was last accepted (or the host was last back)
    stall_warned: bool = False

    @property
    def lease_id(self) -> str:
        return self.rec.lease_id

    @property
    def status(self) -> LeaseStatus:
        return LeaseStatus(self.rec.status)

    @property
    def identity_spki(self) -> bytes:
        return bytes.fromhex(self.rec.identity_spki_hex)

    @cached_property
    def receipt_key(self) -> ec.EllipticCurvePublicKey | RejectReason:
        """The phone's ``K_id`` that signs the receipts, or why none of them can verify."""
        return identity_key(self.identity_spki, self.rec.device_pub)


def lease_view(rec: LeaseRecord) -> Lease:
    """The renter-facing :class:`Lease` of a record."""
    return Lease(
        lease_id=rec.lease_id, status=LeaseStatus(rec.status), device_pub=rec.device_pub, model=rec.model,
        country=rec.country, screen=ScreenInfo.model_validate_json(rec.screen_json),
        price_uusd_per_min=rec.price_uusd_per_min, reserved_uusd=rec.reserved_uusd, gateway_nonce=rec.gateway_nonce,
        created_ms=rec.created_ms, started_ms=rec.started_ms, expires_ms=rec.expires_ms, ended_ms=rec.ended_ms,
        billed_ms=rec.billed_ms, cost_uusd=rec.cost_uusd,
        end_reason=EndReason(rec.end_reason) if rec.end_reason else None)


def _failed(task: asyncio.Task[Any]) -> bool:
    """True if an ending finished without a result (an error, or cancelled): it is started again."""
    return task.done() and (task.cancelled() or task.exception() is not None)


class LeaseService:
    """Creates, drives and ends leases; implements the hub's :class:`~spare.gateway.hub.LeaseEvents`."""

    def __init__(self, settings: Settings, db: Database, registry: Registry, hub: Hub, billing: Billing,
                 streams: StreamHub, clock: Clock, pepper: bytes, supervisor: TaskSupervisor) -> None:
        self._settings = settings
        self._timing = settings.timing
        self._db = db
        self._registry = registry
        self._hub = hub
        self._billing = billing
        self._streams = streams
        self._clock = clock
        self._pepper = pepper
        self._supervisor = supervisor
        self._price = settings.economics.price_uusd_per_min
        self._live: dict[str, LiveLease] = {}
        self._owners: dict[str, str] = {}
        self._ended_owners: OrderedDict[str, str] = OrderedDict()
        self._orphans_stopped: OrderedDict[str, None] = OrderedDict()
        self._alloc_lock = asyncio.Lock()
        self._action_bucket = TokenBucket(rate_per_s=20, burst=40)
        self._min_open_ms: Callable[[], int] = lambda: 0
        self.ledger_lock = asyncio.Lock()
        self.provision_timeout_ms = int(self._timing.provision_timeout_s * 1000)
        self._end_timeout_s = self._timing.end_receipt_timeout_s
        self._grace_ms = int(self._timing.lease_reconnect_grace_s * 1000)
        self._period_ms = self._timing.ledger_period_ms
        self._interval_ms = int(self._timing.receipt_interval_s * 1000)
        self._tolerance_ms = self._timing.clock_skew_tolerance_ms

    def bind_ledger(self, min_open_ms: Callable[[], int]) -> None:
        """Take the ledger writer's start of the oldest open period (the floor of every lease end time)."""
        self._min_open_ms = min_open_ms

    def _ledger_now(self) -> int:
        """The gateway clock, but never inside a ledger period that is already closed (the clock may step back)."""
        return max(self._clock(), self._min_open_ms())

    # ------------------------------------------------------------------ startup

    async def recover(self, last_alive_ms: int | None) -> None:
        """Load open leases after a restart.

        Provisioning leases fail (``GATEWAY_SHUTDOWN``: not the phone's failure). Active leases whose host has been
        gone longer than the reconnect grace (measured from ``last_alive_ms``, the gateway's last heartbeat before
        the restart) end ``DEVICE_LOST`` now; the others wait for their host to reconnect within what is left of
        the grace. An ending the restart cut short is finished with the stop time and reason it persisted.
        """
        async with self._db.read() as tx:
            records = await tx.leases_with_status(OPEN)
            receipts = {rec.lease_id: [_RECEIPT.validate_json(r) for r in await tx.receipts(rec.lease_id)]
                        for rec in records}
        now = self._clock()
        lost_since = last_alive_ms if last_alive_ms is not None else now
        for rec in records:
            live = LiveLease(rec=rec, receipts={r.body.seq: r for r in receipts[rec.lease_id]})
            self._live[rec.lease_id] = live
            self._owners[rec.lease_id] = rec.miner_hotkey
            if rec.status == LeaseStatus.PROVISIONING.value:
                await self._fail(live, "gateway restarted during provisioning", EndReason.GATEWAY_SHUTDOWN)
                continue
            live.lost_since_ms = max(min(lost_since, now), rec.started_ms or rec.provision_ms)
            live.last_receipt_ms = now
            if rec.stop_reason is not None:
                self._spawn_end(live, EndReason(rec.stop_reason))
        LEASES_OPEN.set(self._open_count())
        log.info("open leases recovered", extra={"event": "leases_recovered", "count": len(records)})

    # ------------------------------------------------------------------ renter API

    async def create(self, account: Account, request: LeaseCreate) -> Lease:
        """Allocate a phone and wait until the session is ready.

        A lease whose provisioning fails after allocation is returned with status ``failed`` and end reason
        ``provisioning_failed`` (reservation released, nothing billed). The renter, and a validator running a
        hidden job, can then see that this phone refused or timed out, instead of an anonymous "no device".

        Raises:
            ApiError: RATE_LIMITED, INSUFFICIENT_FUNDS, NO_DEVICE_AVAILABLE (nothing matching could be allocated).
        """
        wanted = DeviceFilter(device_pub=request.device_pub, model=request.model, country=request.country,
                              android_min=request.android_min)
        reserve = request.max_minutes * self._price
        lease_id = new_lease_id()
        async with self._alloc_lock:
            live = await self._allocate(account, request, wanted, lease_id, reserve)
        sent = await self._hub.send_to(live.rec.miner_hotkey, LeaseStart(
            lease_id=lease_id, device_pub=live.rec.device_pub, gateway_nonce=live.rec.gateway_nonce,
            expires_ms=live.rec.provision_ms + self.provision_timeout_ms + request.max_minutes * MS_PER_MIN))
        if not sent:
            await self._fail(live, "the phone's host is not connected")
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(self.provision_timeout_ms / 1000):
                await live.ready.wait()
        if live.status is LeaseStatus.PROVISIONING:
            await self._stop_host(live, EndReason.PROVISIONING_FAILED)
            await self._fail(live, "the phone did not start the session in time")
        if live.status is not LeaseStatus.ACTIVE:
            log.info("lease provisioning failed", extra={"event": "provisioning_failed", "lease_id": lease_id,
                                                         "reason": (live.failure or "unknown")[:200]})
        return lease_view(live.rec)

    async def _allocate(self, account: Account, request: LeaseCreate, wanted: DeviceFilter, lease_id: str,
                        reserve: int) -> LiveLease:
        candidates = self._rentable(wanted)
        now = self._clock()
        if not candidates:
            await self._record_unmet(account, wanted, reserve, now)
            raise ApiError(ErrorCode.NO_DEVICE_AVAILABLE, "no matching phone is available right now")
        device, recorded = self._registry.allocate(lease_id, candidates)
        identity = device.identity_spki_der
        if identity is None:
            raise ApiError(ErrorCode.NO_DEVICE_AVAILABLE, "no matching phone is available right now")
        provision_ms = max(now, device.idle_since_ms or 0)  # never before the phone's previous lease ended
        async with self._db.transaction() as tx:
            funding = await self._billing.reserve(tx, account.account_id, lease_id, reserve)
            rec = self._record(account, request, device, recorded, lease_id, reserve, funding.rail.value,
                               funding.rail_ref, identity, now, provision_ms)
            await tx.insert_lease(rec)
        self._registry.mark_leased(device.device_pub, lease_id)
        live = LiveLease(rec=rec)
        self._live[lease_id] = live
        self._owners[lease_id] = rec.miner_hotkey
        LEASES_OPEN.set(self._open_count())
        log.info("lease allocated", extra={"event": "lease_allocated", "lease_id": lease_id,
                                           "device_pub": device.device_pub, "miner_hotkey": device.miner_hotkey,
                                           "candidates": len(recorded)})
        return live

    def _rentable(self, wanted: DeviceFilter) -> list[Device]:
        """Rentable phones matching ``wanted`` that have no unfinished lease (one may still be ending before its
        host, and so the registry's mark, is back)."""
        busy = {live.rec.device_pub for live in self._live.values()}
        return [d for d in self._registry.rentable(wanted) if d.device_pub not in busy]

    def _record(self, account: Account, request: LeaseCreate, device: Device, candidates: tuple[Candidate, ...],
                lease_id: str, reserve: int, rail: str, rail_ref: str, identity: bytes, now: int,
                provision_ms: int) -> LeaseRecord:
        by_device = request.device_pub is not None
        spec = device.announcement.spec
        return LeaseRecord(
            lease_id=lease_id, account_id=account.account_id, renter_ref=account.renter_ref,
            device_pub=device.device_pub, miner_hotkey=device.miner_hotkey, identity_spki_hex=identity.hex(),
            status=LeaseStatus.PROVISIONING.value, model=spec.model, demand_class=device.demand_class,
            country=device.country, screen_json=spec.screen.model_dump_json(), price_uusd_per_min=self._price,
            reserved_uusd=reserve, minutes_total=request.max_minutes, gateway_nonce=new_nonce_hex(), rail=rail,
            rail_ref=rail_ref, alloc=(AllocMode.DEVICE if by_device else AllocMode.FILTER).value,
            filter_model=None if by_device else request.model, filter_country=None if by_device else request.country,
            filter_android_min=None if by_device else request.android_min,
            candidates_json=json.dumps([[c.device_pub, c.idle_since_ms] for c in candidates]),
            created_ms=now, provision_ms=provision_ms)

    async def _record_unmet(self, account: Account, wanted: DeviceFilter, reserve: int, now: int) -> None:
        """Unmet demand: a request by filter that names a model, from a renter who could pay the full reservation,
        while no phone of that model was free. Extra filters (country, Android release) or one busy named phone
        are not a shortage of the class."""
        if wanted.device_pub is not None or wanted.model is None or self._rentable(DeviceFilter(model=wanted.model)):
            return
        async with self._db.transaction() as tx:
            if await self._billing.covering_rail(tx, account.account_id, reserve) is None:
                return
            await self._add_demand(tx, account.renter_ref, demand_class(wanted.model), "unmet", now)

    async def _add_demand(self, tx: Tx, renter_ref: str, cls: str, kind: str, now: int) -> None:
        renter = renter_pseudonym(self._pepper, renter_ref, now)
        await tx.add_demand(now // self._period_ms, cls, renter, kind)

    async def get(self, account: Account, lease_id: str) -> Lease | LeaseClosed:
        """The lease, or its :class:`LeaseClosed` once ended."""
        rec = await self._owned(account, lease_id)
        if rec.status in OPEN:
            return lease_view(rec)
        return await self.closed_view(rec)

    async def closed_view(self, rec: LeaseRecord) -> LeaseClosed:
        async with self._db.read() as tx:
            leaf_json = await tx.leaf(rec.lease_id)
            raw = await tx.receipts(rec.lease_id)
        if leaf_json is None:
            return LeaseClosed(lease=lease_view(rec), leaf=None, receipts=[])
        leaf = LedgerLeaf.model_validate_json(leaf_json)
        receipts = sorted((_RECEIPT.validate_json(r) for r in raw), key=lambda r: r.body.seq)
        return LeaseClosed(lease=lease_view(rec), leaf=leaf, receipts=receipts[:leaf.receipt_count])

    async def extend(self, account: Account, lease_id: str, minutes: int) -> Lease:
        """Add ``minutes`` to an active lease (reserving them) and tell the host the new expiry (again after its
        next reconnect, in case this message is lost)."""
        await self._owned(account, lease_id)
        live = self._active(lease_id)
        rec = live.rec
        if rec.minutes_total + minutes > MAX_LEASE_MINUTES:
            raise ApiError(ErrorCode.INVALID_REQUEST, f"a lease lasts at most {MAX_LEASE_MINUTES} minutes in total")
        extra = minutes * rec.price_uusd_per_min
        assert rec.expires_ms is not None
        expires = rec.expires_ms + minutes * MS_PER_MIN
        async with self._db.transaction() as tx:
            await self._billing.extend(tx, account.account_id, lease_id, Rail(rec.rail), extra)
            await tx.update_lease(lease_id, expires_ms=expires, minutes_total=rec.minutes_total + minutes,
                                  reserved_uusd=rec.reserved_uusd + extra)
        rec.expires_ms, rec.minutes_total, rec.reserved_uusd = expires, rec.minutes_total + minutes, \
            rec.reserved_uusd + extra
        await self._hub.send_to(rec.miner_hotkey, LeaseExpiry(lease_id=lease_id, expires_ms=expires))
        return lease_view(rec)

    async def act(self, account: Account, lease_id: str, action: Action) -> ActionResult:
        """Run one device action on an active lease.

        Raises:
            ApiError: LEASE_NOT_FOUND, LEASE_NOT_ACTIVE (ended or host reconnecting), RATE_LIMITED,
                ACTION_TIMEOUT.
        """
        await self._owned(account, lease_id)
        live = self._active(lease_id)
        if not self._action_bucket.allow(account.account_id):
            raise ApiError(ErrorCode.RATE_LIMITED, "too many actions, slow down")
        timeout_ms = ACTION_TIMEOUT_MS.get(action.action, int(self._timing.action_timeout_s * 1000))
        async with live.action_lock:
            if live.status is not LeaseStatus.ACTIVE:
                raise ApiError(ErrorCode.LEASE_NOT_ACTIVE, "the lease has ended")
            try:
                result = await self._hub.request_action(live.rec.miner_hotkey, lease_id, action, timeout_ms,
                                                        timeout_ms / 1000 + ACTION_WAIT_MARGIN_S)
            except HostGone:
                raise ApiError(ErrorCode.LEASE_NOT_ACTIVE,
                               "the phone's host is reconnecting; retry in a few seconds") from None
            except TimeoutError:
                raise ApiError(ErrorCode.ACTION_TIMEOUT, f"no answer within {timeout_ms} ms") from None
        ACTIONS.inc(action=action.action.value, ok=str(result.ok).lower())
        return result

    async def screenshot(self, account: Account, lease_id: str, *, max_size: int = 1024,
                         quality: int = 75) -> ActionResult:
        """A JPEG screenshot (``ActionResult.image_jpeg_b64``); action failures become :class:`ApiError`."""
        result = await self.act(account, lease_id, ScreenshotAction(max_size=max_size, quality=quality))
        if not result.ok or result.image_jpeg_b64 is None:
            raise _action_failure(result)
        return result

    async def release(self, account: Account, lease_id: str) -> LeaseClosed:
        """End the lease now (``RELEASED``) and return its closed record with leaf and receipts."""
        rec = await self._owned(account, lease_id)
        live = self._live.get(lease_id)
        if live is None or rec.status not in OPEN:
            return await self.closed_view(rec)
        return await self.end(live, EndReason.RELEASED)

    def footer(self, lease_id: str) -> str:
        """One line with time used, money so far and time left (for MCP results)."""
        live = self._live.get(lease_id)
        if live is None or live.rec.started_ms is None:
            return f"lease {lease_id}"
        rec = live.rec
        now = self._clock()
        used = max(0, now - rec.started_ms)
        cost = used * rec.price_uusd_per_min // MS_PER_MIN
        left = max(0, (rec.expires_ms or now) - now)
        return (f"lease {lease_id}: {used / MS_PER_MIN:.1f} min used, ${cost / 1_000_000:.2f} so far, "
                f"{left / MS_PER_MIN:.1f} min left")

    def is_active(self, lease_id: str) -> bool:
        live = self._live.get(lease_id)
        return live is not None and live.status is LeaseStatus.ACTIVE and live.closing is None

    async def check_viewer(self, account: Account, lease_id: str) -> None:
        """Raise unless ``account`` owns the active lease ``lease_id`` (for view tickets)."""
        await self._owned(account, lease_id)
        self._active(lease_id)

    async def stream_control(self, lease_id: str, enabled: bool) -> None:
        live = self._live.get(lease_id)
        if live is not None:
            await self._hub.send_to(live.rec.miner_hotkey, StreamControl(lease_id=lease_id, enabled=enabled))

    async def _owned(self, account: Account, lease_id: str) -> LeaseRecord:
        live = self._live.get(lease_id)
        if live is not None and live.rec.account_id == account.account_id:
            return live.rec
        async with self._db.read() as tx:
            rec = await tx.lease(lease_id)
        if rec is None or rec.account_id != account.account_id:
            raise ApiError(ErrorCode.LEASE_NOT_FOUND, "no such lease")
        return rec

    def _active(self, lease_id: str) -> LiveLease:
        live = self._live.get(lease_id)
        if live is None or live.status is not LeaseStatus.ACTIVE or live.closing is not None:
            raise ApiError(ErrorCode.LEASE_NOT_ACTIVE, "the lease is not active")
        if live.lost_since_ms is not None:
            raise ApiError(ErrorCode.LEASE_NOT_ACTIVE, "the phone's host is reconnecting; retry in a few seconds")
        return live

    def _open_count(self) -> int:
        return sum(1 for live in self._live.values() if live.rec.status in OPEN)

    # ------------------------------------------------------------------ hub events

    async def lease_owner(self, lease_id: str) -> str | None:
        owner = self._owners.get(lease_id) or self._ended_owners.get(lease_id)
        if owner is None:  # a lease ended before this start (late or replayed message): ask the database once
            async with self._db.read() as tx:
                rec = await tx.lease(lease_id)
            if rec is None:
                return None
            owner = rec.miner_hotkey
            self._remember_ended(lease_id, owner)
        return owner

    def live_owner(self, lease_id: str) -> str | None:
        return self._owners.get(lease_id)

    def _remember_ended(self, lease_id: str, owner: str) -> None:
        """Owners of ended leases, for late messages about them (bounded: the oldest are forgotten)."""
        self._ended_owners[lease_id] = owner
        self._ended_owners.move_to_end(lease_id)
        while len(self._ended_owners) > ENDED_OWNERS_MAX:
            self._ended_owners.popitem(last=False)

    async def on_hello(self, conn: HostConnection, hello: Hello) -> list[str]:
        """Reconcile after a (re)connect; returns the leases the host keeps running (``Welcome.open_leases``).

        Every open lease of the miner stays marked on its phone until it is finalized, so the phone cannot be rented
        twice. A lease the host still runs is kept, also one that is being ended (:meth:`after_welcome` repeats its
        ``LeaseStop``, so its END receipt still arrives); the others end (``DEVICE_LOST``, or
        ``PROVISIONING_FAILED`` before they started).
        """
        reported = {o.lease_id: o.device_pub for o in hello.open_leases}
        kept: list[str] = []
        for live in list(self._live.values()):
            rec = live.rec
            if rec.miner_hotkey != conn.miner_hotkey or rec.status not in OPEN:
                continue
            self._registry.mark_leased(rec.device_pub, rec.lease_id)
            if reported.get(rec.lease_id) == rec.device_pub:
                live.lost_since_ms = None
                live.last_receipt_ms = self._clock()  # the host replays what it buffered while away
                kept.append(rec.lease_id)
            elif live.closing is not None:
                continue  # being ended already (or retried after a failure)
            elif rec.status == LeaseStatus.PROVISIONING.value:
                self._spawn_end(live, EndReason.PROVISIONING_FAILED)
            else:
                self._spawn_end(live, EndReason.DEVICE_LOST, live.lost_since_ms)
        return kept

    async def after_welcome(self, conn: HostConnection, kept: list[str]) -> None:
        """Repeat what the host may have missed while it was away: ``LeaseStop`` for a kept lease that is being
        ended (or was finalized since ``Welcome``), ``LeaseExpiry`` for the other kept leases (an extension's
        message can die with the old socket)."""
        for lease_id in kept:
            live = self._live.get(lease_id)
            message: WireModel
            if live is not None and live.closing is None:
                if live.rec.expires_ms is None:
                    continue  # still provisioning: LeaseReady sets the expiry
                message = LeaseExpiry(lease_id=lease_id, expires_ms=live.rec.expires_ms)
            else:
                message = LeaseStop(lease_id=lease_id, reason=await self._end_reason(lease_id))
            with contextlib.suppress(HostGone):
                await conn.send(message)

    async def _end_reason(self, lease_id: str) -> EndReason:
        """Why a lease that is ending, or ended a moment ago, ends."""
        live = self._live.get(lease_id)
        if live is not None and live.end_reason is not None:
            return live.end_reason
        async with self._db.read() as tx:
            rec = await tx.lease(lease_id)
        return EndReason(rec.end_reason) if rec is not None and rec.end_reason else EndReason.RELEASED

    async def on_lease_ready(self, conn: HostConnection, message: LeaseReady) -> None:
        live = self._live.get(message.lease_id)
        if live is None:
            await self._stop_orphan(conn, message.lease_id)
            return
        if live.status is not LeaseStatus.PROVISIONING or live.rec.device_pub != message.device_pub:
            return
        now = self._clock()
        accepted, reason = self._check_receipt(live, message.start_receipt, now)
        if not accepted or message.start_receipt.body.kind is not ReceiptKind.START:
            log.warning("start receipt rejected", extra={"event": "start_receipt_rejected",
                                                         "lease_id": live.lease_id, "reason": reason})
            await self._stop_host(live, EndReason.PROVISIONING_FAILED)
            await self._fail(live, "the phone's start receipt did not verify")
            return
        rec = live.rec
        expires = now + rec.minutes_total * MS_PER_MIN
        async with self._db.transaction() as tx:
            await tx.insert_receipt(live.lease_id, 0, message.start_receipt.model_dump_json())
            await tx.update_lease(live.lease_id, status=LeaseStatus.ACTIVE.value, started_ms=now, expires_ms=expires,
                                  screen_json=message.screen.model_dump_json())
            if rec.alloc == AllocMode.FILTER.value:
                await self._add_demand(tx, rec.renter_ref, rec.demand_class, "served", now)
        live.receipts[0] = message.start_receipt
        live.last_receipt_ms = now
        rec.status, rec.started_ms, rec.expires_ms = LeaseStatus.ACTIVE.value, now, expires
        rec.screen_json = message.screen.model_dump_json()
        live.ready.set()
        await self._hub.send_to(rec.miner_hotkey, LeaseExpiry(lease_id=live.lease_id, expires_ms=expires))
        log.info("lease active", extra={"event": "lease_active", "lease_id": live.lease_id})

    async def on_lease_failed(self, conn: HostConnection, message: LeaseFailed) -> None:
        live = self._live.get(message.lease_id)
        if live is not None and live.status is LeaseStatus.PROVISIONING:
            await self._fail(live, f"the phone refused the session: {message.error[:200]}")

    async def on_receipt(self, conn: HostConnection, message: ReceiptPush) -> None:
        live = self._live.get(message.lease_id)
        if live is None or live.rec.status not in OPEN:
            await self._stop_orphan(conn, message.lease_id)
            return
        await self._accept_receipt(live, message.receipt)

    async def on_lease_ended(self, conn: HostConnection, message: LeaseEnded) -> None:
        live = self._live.get(message.lease_id)
        if live is None or live.rec.status not in OPEN:
            return
        if message.end_receipt is not None:
            await self._accept_receipt(live, message.end_receipt)
        live.host_ended.set()
        rec = live.rec
        if live.status is LeaseStatus.PROVISIONING:
            await self._fail(live, f"the host ended the session ({message.reason.value})")
            return
        if (message.reason is EndReason.EXPIRED and rec.expires_ms is not None
                and self._clock() < rec.expires_ms - self._tolerance_ms):
            HOST_FAULTS.inc(reason="early_expiry")
            log.warning("host ended a lease as expired before its expiry", extra={
                "event": "host_fault", "lease_id": rec.lease_id, "miner_hotkey": rec.miner_hotkey,
                "reason": "early_expiry"})
        reason = await self._persist_stop(live, message.reason, None)  # before the host is told it is stored
        self._spawn_end(live, reason)

    async def _stop_orphan(self, conn: HostConnection, lease_id: str) -> None:
        """The host runs a lease the gateway no longer has open: tell it to stop (once per lease)."""
        if lease_id in self._orphans_stopped:
            return
        self._orphans_stopped[lease_id] = None
        while len(self._orphans_stopped) > ORPHANS_STOPPED_MAX:
            self._orphans_stopped.popitem(last=False)
        log.info("host reports a lease that is not open, stopping it", extra={
            "event": "orphan_lease_stopped", "lease_id": lease_id, "miner_hotkey": conn.miner_hotkey})
        with contextlib.suppress(HostGone):
            await conn.send(LeaseStop(lease_id=lease_id, reason=await self._end_reason(lease_id)))

    async def on_device_gone(self, conn: HostConnection, device_pub: str) -> None:
        for live in self._live.values():
            if live.rec.device_pub == device_pub and live.rec.status in OPEN and live.lost_since_ms is None:
                live.lost_since_ms = self._clock()

    async def on_host_lost(self, conn: HostConnection) -> None:
        now = self._clock()
        for live in list(self._live.values()):
            if live.rec.miner_hotkey != conn.miner_hotkey or live.rec.status not in OPEN:
                continue
            if live.status is LeaseStatus.PROVISIONING:
                await self._fail(live, "the phone's host disconnected during provisioning")
            elif live.lost_since_ms is None:
                live.lost_since_ms = now
                log.info("lease host lost", extra={"event": "lease_host_lost", "lease_id": live.lease_id})

    # ------------------------------------------------------------------ receipts

    def _check_receipt(self, live: LiveLease, receipt: Receipt, now: int) -> tuple[bool, str]:
        """Does ``receipt`` extend the lease's accepted receipts? Only the new receipt is checked, against the last
        accepted one and the START receipt (the accepted ones already form a valid prefix); the full walk runs
        once, when the leaf is built."""
        key = live.receipt_key
        if isinstance(key, RejectReason):
            return False, key.value
        ctx = ReceiptContext(lease_id=live.lease_id, device_pub=live.rec.device_pub,
                             miner_hotkey=live.rec.miner_hotkey, gateway_nonce=live.rec.gateway_nonce,
                             start_ms=live.rec.provision_ms, end_ms=now)
        reason = next_receipt_problem(receipt, live.receipts.get(len(live.receipts) - 1), live.receipts.get(0), key,
                                      ctx, self._interval_ms, self._tolerance_ms)
        return (True, "") if reason is None else (False, reason.value)

    async def _accept_receipt(self, live: LiveLease, receipt: Receipt) -> bool:
        seq = receipt.body.seq
        if seq in live.receipts:
            return False  # dedupe on (lease_id, seq)
        accepted, reason = self._check_receipt(live, receipt, self._clock())
        if not accepted:
            RECEIPTS_REJECTED.inc(reason=reason)
            log.warning("receipt rejected", extra={"event": "receipt_rejected", "lease_id": live.lease_id,
                                                   "seq": seq, "reason": reason})
            return False
        async with self._db.transaction() as tx:
            await tx.insert_receipt(live.lease_id, seq, receipt.model_dump_json())
        live.receipts[seq] = receipt
        live.last_receipt_ms, live.stall_warned = self._clock(), False
        return True

    def last_served_ms(self, lease_id: str) -> int:
        """``served_ms`` of the highest accepted receipt (0 if none)."""
        live = self._live.get(lease_id)
        if live is None or not live.receipts:
            return 0
        return live.receipts[max(live.receipts)].body.served_ms

    # ------------------------------------------------------------------ ending

    def _spawn_end(self, live: LiveLease, reason: EndReason, stop_ms: int | None = None) -> None:
        if live.closing is None or _failed(live.closing):
            self._supervisor.spawn(f"end:{live.lease_id}", self.end(live, reason, stop_ms=stop_ms))

    async def end(self, live: LiveLease, reason: EndReason, *, stop_ms: int | None = None) -> LeaseClosed:
        """End a lease once; concurrent callers share the same result. An ending that failed is started again."""
        if live.closing is None or _failed(live.closing):
            live.end_reason = reason
            live.closing = asyncio.create_task(self._close(live, reason, stop_ms), name=f"close:{live.lease_id}")
        return await asyncio.shield(live.closing)

    async def _close(self, live: LiveLease, reason: EndReason, stop_ms: int | None) -> LeaseClosed:
        try:
            return await self._close_once(live, reason, stop_ms)
        except Exception as exc:
            live.close_failures += 1
            delay = min(CLOSE_RETRY_MAX_MS, CLOSE_RETRY_MS << min(live.close_failures - 1, 16))
            live.retry_at_ms = self._clock() + delay
            LEASE_CLOSE_FAILURES.inc()
            log.error("ending a lease failed, retrying in %d ms: %s", delay, type(exc).__name__,
                      extra={"event": "lease_close_failed", "lease_id": live.lease_id})
            raise

    async def _persist_stop(self, live: LiveLease, reason: EndReason, stop_ms: int | None) -> EndReason:
        """Persist an active lease's stop time (never after the paid ``expires_ms``) and reason, once. Returns the
        reason the lease ends with: a retried or recovered ending keeps its first stop and reason."""
        rec = live.rec
        if rec.stop_ms is None:
            stop = stop_ms if stop_ms is not None else self._clock()
            if rec.expires_ms is not None:
                stop = min(stop, rec.expires_ms)  # never meter past the paid time
            async with self._db.transaction() as tx:
                await tx.update_lease(rec.lease_id, stop_ms=stop, stop_reason=reason.value)
            rec.stop_ms, rec.stop_reason = stop, reason.value
        elif rec.stop_reason is not None:
            reason = EndReason(rec.stop_reason)
        return reason

    async def _close_once(self, live: LiveLease, reason: EndReason, stop_ms: int | None) -> LeaseClosed:
        rec = live.rec
        if rec.status == LeaseStatus.ACTIVE.value:
            reason = await self._persist_stop(live, reason, stop_ms)
            live.end_reason = reason
            if reason is not EndReason.DEVICE_LOST and not live.host_ended.is_set():
                await self._stop_host(live, reason)
                with contextlib.suppress(TimeoutError):
                    async with asyncio.timeout(self._end_timeout_s):
                        await live.host_ended.wait()
        else:
            await self._stop_host(live, reason)
        return await self._finalize(live, reason)

    async def _stop_host(self, live: LiveLease, reason: EndReason) -> None:
        with contextlib.suppress(HostGone):
            await self._hub.send_to(live.rec.miner_hotkey, LeaseStop(lease_id=live.lease_id, reason=reason))

    async def _finalize(self, live: LiveLease, reason: EndReason) -> LeaseClosed:
        rec = live.rec
        async with self.ledger_lock:
            if rec.status not in OPEN:  # failed meanwhile on another path (provisioning)
                return await self.closed_view(rec)
            started = rec.status == LeaseStatus.ACTIVE.value
            end_ms = max(self._ledger_now(), rec.provision_ms)
            built = self._build_leaf(live, end_ms) if started else None
            cost = built.leaf.amount_uusd if built is not None else 0
            status = LeaseStatus.ENDED.value if started or reason is EndReason.RELEASED else LeaseStatus.FAILED.value
            async with self._db.transaction() as tx:
                if built is not None:
                    await tx.insert_leaf(rec.lease_id, 0, built.leaf.period, built.leaf.model_dump_json(),
                                         built.leaf.receipt_count)
                await self._billing.settle(tx, rec.lease_id, cost)
                if built is not None and built.leaf.rail is Rail.CARD:  # a dispute may have left the charge unpaid
                    await refunds.take_back_unpaid(tx, self._billing, rec.account_id, built.leaf)
                await tx.update_lease(rec.lease_id, status=status, ended_ms=end_ms, end_reason=reason.value,
                                      billed_ms=built.leaf.billed_ms if built else 0, cost_uusd=cost)
                await tx.count_lease_end(end_ms // self._period_ms, rec.device_pub, failed=reason in FAILURE_REASONS)
            rec.status, rec.ended_ms, rec.end_reason = status, end_ms, reason.value
            rec.billed_ms, rec.cost_uusd = (built.leaf.billed_ms if built else 0), cost
        LEASES_ENDED.inc(reason=reason.value)
        if not started:
            live.failure = f"the lease ended before the session started ({reason.value})"
        live.ready.set()
        self._registry.mark_free(rec.device_pub, rec.lease_id, end_ms)
        self._live.pop(rec.lease_id, None)
        self._remember_ended(rec.lease_id, self._owners.pop(rec.lease_id, rec.miner_hotkey))
        LEASES_OPEN.set(self._open_count())
        await self._streams.end(rec.lease_id, reason)
        log.info("lease ended", extra={"event": "lease_ended", "lease_id": rec.lease_id, "reason": reason.value,
                                       "billed_ms": rec.billed_ms, "cost_uusd": cost})
        if built is None:
            return LeaseClosed(lease=lease_view(rec), leaf=None, receipts=[])
        return LeaseClosed(lease=lease_view(rec), leaf=built.leaf, receipts=list(built.receipts))

    def _build_leaf(self, live: LiveLease, end_ms: int) -> BuiltLeaf | None:
        rec = live.rec
        assert rec.started_ms is not None
        stop = rec.stop_ms if rec.stop_ms is not None else end_ms
        metered = min(max(0, stop - rec.started_ms), end_ms - rec.provision_ms, rec.minutes_total * MS_PER_MIN)
        candidates = tuple(Candidate(pub, idle) for pub, idle in json.loads(rec.candidates_json))
        facts = LeaseFacts(
            lease_id=rec.lease_id, miner_hotkey=rec.miner_hotkey, device_pub=rec.device_pub,
            gateway_nonce=rec.gateway_nonce, renter_ref=rec.renter_ref, rail=Rail(rec.rail), rail_ref=rec.rail_ref,
            price_uusd_per_min=rec.price_uusd_per_min, metered_ms=metered, start_ms=rec.provision_ms, end_ms=end_ms,
            demand_class=rec.demand_class, alloc=AllocMode(rec.alloc), candidates=candidates,
            filter_model=rec.filter_model, filter_country=rec.filter_country,
            filter_android_min=rec.filter_android_min)
        try:
            return build_lease_leaf(facts, list(live.receipts.values()), identity_spki_der=live.identity_spki,
                                    pepper=self._pepper, period_ms=self._period_ms,
                                    receipt_interval_ms=self._interval_ms, tolerance_ms=self._tolerance_ms)
        except (LedgerError, ValidationError) as exc:
            LEAF_FAILURES.inc()
            log.error("cannot build the leaf; the lease is not charged", extra={"event": "leaf_failed",
                                                                               "lease_id": rec.lease_id,
                                                                               "reason": str(exc)[:200]})
            return None

    async def _fail(self, live: LiveLease, why: str, reason: EndReason = EndReason.PROVISIONING_FAILED) -> None:
        """A lease that never became active: FAILED, reservation released, no leaf."""
        rec = live.rec
        async with self.ledger_lock:
            if rec.status != LeaseStatus.PROVISIONING.value:
                return  # active, or failed or ended on another path meanwhile
            now = self._ledger_now()
            async with self._db.transaction() as tx:
                await self._billing.settle(tx, rec.lease_id, 0)
                await tx.update_lease(rec.lease_id, status=LeaseStatus.FAILED.value, ended_ms=now,
                                      end_reason=reason.value, billed_ms=0, cost_uusd=0)
                await tx.count_lease_end(now // self._period_ms, rec.device_pub, failed=reason in FAILURE_REASONS)
            rec.status, rec.ended_ms, rec.end_reason = LeaseStatus.FAILED.value, now, reason.value
            rec.billed_ms, rec.cost_uusd = 0, 0
        live.failure = why
        live.ready.set()
        self._registry.mark_free(rec.device_pub, rec.lease_id, now)
        self._live.pop(rec.lease_id, None)
        self._remember_ended(rec.lease_id, self._owners.pop(rec.lease_id, rec.miner_hotkey))
        LEASES_OPEN.set(self._open_count())
        LEASES_ENDED.inc(reason=reason.value)
        log.info("lease failed", extra={"event": "lease_failed", "lease_id": rec.lease_id, "reason": why[:200]})

    # ------------------------------------------------------------------ timers

    async def run_timers(self) -> None:
        """Expire leases, time out provisioning, end leases whose host stayed away past the grace and retry
        endings that failed."""
        while True:
            await asyncio.sleep(EXPIRY_TICK_S)
            self.check_timers()

    def check_timers(self) -> None:
        now = self._clock()
        for live in list(self._live.values()):
            rec = live.rec
            if live.closing is not None:
                if _failed(live.closing) and now >= live.retry_at_ms and live.end_reason is not None:
                    self._spawn_end(live, live.end_reason)
                continue
            if live.lost_since_ms is not None and now - live.lost_since_ms >= self._grace_ms:
                self._spawn_end(live, EndReason.DEVICE_LOST, live.lost_since_ms)
            elif rec.status == LeaseStatus.ACTIVE.value and rec.expires_ms is not None and now >= rec.expires_ms:
                self._spawn_end(live, EndReason.EXPIRED, rec.expires_ms)
            elif (rec.status == LeaseStatus.PROVISIONING.value
                  and now - rec.provision_ms > self.provision_timeout_ms + PROVISION_SLACK_MS):
                self._spawn_end(live, EndReason.PROVISIONING_FAILED)
            elif rec.status == LeaseStatus.ACTIVE.value and live.lost_since_ms is None:
                self._check_receipts(live, now)

    def _check_receipts(self, live: LiveLease, now: int) -> None:
        """The receipt watchdog: warn, then end a lease whose connected host stopped delivering receipts."""
        silent_ms = now - live.last_receipt_ms - self._tolerance_ms
        if silent_ms > RECEIPT_STALL_END * self._interval_ms:
            RECEIPTS_STALLED.inc(action="ended")
            log.warning("no receipts from the phone, ending the lease", extra={
                "event": "receipts_stalled", "lease_id": live.lease_id, "miner_hotkey": live.rec.miner_hotkey})
            self._spawn_end(live, EndReason.HOST_ERROR)
        elif silent_ms > RECEIPT_STALL_WARN * self._interval_ms and not live.stall_warned:
            live.stall_warned = True
            RECEIPTS_STALLED.inc(action="warned")
            log.warning("no receipts from the phone for %d ms", now - live.last_receipt_ms, extra={
                "event": "receipts_stalled", "lease_id": live.lease_id, "miner_hotkey": live.rec.miner_hotkey})

    async def shutdown(self, timeout_s: float) -> None:
        """Let lease endings already in progress finish for up to ``timeout_s``, then cancel the rest.

        Open leases are not ended: they stay open in the database and survive a restart within the reconnect
        grace. An ending cut short keeps its persisted stop time and reason, and :meth:`recover` finishes it.
        """
        tasks = [live.closing for live in self._live.values() if live.closing is not None]
        if not tasks:
            return
        _done, pending = await asyncio.wait(tasks, timeout=timeout_s)
        for task in pending:
            task.cancel()
        for task in pending:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task


def _action_failure(result: ActionResult) -> ApiError:
    if result.error_code is ActionError.TIMEOUT:
        return ApiError(ErrorCode.ACTION_TIMEOUT, result.error or "the phone did not answer in time")
    if result.error_code is ActionError.NOT_IN_SESSION:
        return ApiError(ErrorCode.LEASE_NOT_ACTIVE, result.error or "the session is no longer active on the phone")
    return ApiError(ErrorCode.INTERNAL, f"screenshot failed: {result.error or 'device error'}")
