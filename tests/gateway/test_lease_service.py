"""The lease service on its own (real database and billing, stub hub, registry and streams): billing at the paid
expiry, receipt checks on arrival, which end reasons a host may choose, what counts against a phone, a gateway
shutdown, demand, rate limits and the liveness hook."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from fractions import Fraction
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from spare.config import Network, Profile, Settings
from spare.crypto import p256
from spare.gateway import leases as lease_module
from spare.gateway.auth import Account
from spare.gateway.billing import Billing
from spare.gateway.db import Database, LeaseRecord
from spare.gateway.errors import ApiError
from spare.gateway.hub import HOST_FAULTS
from spare.gateway.leases import LeaseService, LiveLease
from spare.gateway.registry import DeviceFilter, Registry
from spare.gateway.util import DAY_MS, TaskSupervisor
from spare.protocol.attest import device_pub_from_spki
from spare.protocol.common import WireModel, b64e, new_lease_id, new_nonce_hex
from spare.protocol.devices import ScreenInfo
from spare.protocol.hub import Hello, LeaseEnded, LeaseReady, LeaseStop
from spare.protocol.leases import MAX_LEASE_MINUTES, EndReason, LeaseCreate, LeaseStatus
from spare.protocol.ledger import Rail
from spare.protocol.receipts import Receipt, ReceiptBody, ReceiptKind, receipt_preimage
from spare.protocol.renter import ErrorCode, LeaseClosed
from spare.scoring.reliability import reliability_by_device_id, usage_gate_open

from ..scoring.builders import ECON, device_id, jobs
from .env import until

HOTKEY = "5GNJqTPyNqANBkUVMN1LPPrxXnFouWXoe2wNSmmEoLctxiZY"
OTHER_HOTKEY = "5HGjWAeFDfFCWPsjFQdVV2Msvz2XtMktvgocEZcCj68kUMaw"
ACCOUNT = "acct_" + "1" * 16
RENTER_REF = "r" * 16
OTHER_ACCOUNT = "acct_" + "7" * 16
OTHER_RENTER_REF = "o" * 16
T0 = 1_800_000_000_000  # the start of a (prod) ledger period
INTERVAL_MS = 60_000  # the prod receipt interval
SCREEN = ScreenInfo(width=1080, height=2400, density_dpi=420)


class StubHub:
    """Records what is sent. ``connected`` False answers like a host that is not connected, ``hang`` like a host that
    stopped reading its socket (the send never returns)."""

    def __init__(self) -> None:
        self.sent: list[WireModel] = []
        self.connected = False
        self.hang = False

    async def send_to(self, miner_hotkey: str, message: WireModel) -> bool:
        self.sent.append(message)
        if self.hang:
            await asyncio.Event().wait()
        return self.connected


@dataclass
class StubDevice:
    """A phone as the lease service reads it from the registry (owned, its model attested)."""

    device_pub: str
    model_slug: str = "pixel-8a"
    identity_spki_der: bytes | None = None
    free: bool = True
    owned: bool = True
    miner_hotkey: str = HOTKEY
    idle_since_ms: int | None = 0
    country: str = "DE"

    @property
    def demand_class(self) -> str:
        return self.model_slug

    @property
    def announcement(self) -> Any:
        return SimpleNamespace(spec=SimpleNamespace(model=self.model_slug, screen=SCREEN))

    def best_verdict(self, period: int) -> Any:
        return SimpleNamespace(facts=SimpleNamespace(model_slug=self.model_slug))


@dataclass
class StubRegistry:
    phones: list[StubDevice] = field(default_factory=list)
    attest_period: int = 1
    allocate = staticmethod(Registry.allocate)

    def devices(self) -> list[StubDevice]:
        return list(self.phones)

    def rentable(self, wanted: DeviceFilter) -> list[StubDevice]:
        return [d for d in self.phones if d.free and wanted.device_pub in (None, d.device_pub)
                and wanted.model in (None, d.model_slug)]

    def mark_leased(self, device_pub: str, lease_id: str) -> None:
        self._set_free(device_pub, False)

    def mark_free(self, device_pub: str, lease_id: str, at_ms: int) -> None:
        self._set_free(device_pub, True)

    def _set_free(self, device_pub: str, free: bool) -> None:
        for device in self.phones:
            if device.device_pub == device_pub:
                device.free = free


class StubStreams:
    async def end(self, lease_id: str, reason: EndReason) -> None: ...


class Clock:
    def __init__(self, now: int) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


@dataclass
class Phone:
    key: ec.EllipticCurvePrivateKey
    spki: bytes

    @property
    def device_pub(self) -> str:
        return device_pub_from_spki(self.spki)

    def receipt(self, lease_id: str, nonce: str, kind: ReceiptKind, seq: int, t_ms: int, served_ms: int) -> Receipt:
        body = ReceiptBody(kind=kind, lease_id=lease_id, device_pub=self.device_pub, miner_hotkey=HOTKEY, seq=seq,
                           t_ms=t_ms, served_ms=served_ms, gateway_nonce=nonce)
        return Receipt(body=body, sig=b64e(p256.sign(self.key, receipt_preimage(body))))

    def session(self, lease_id: str, nonce: str, start_t: int, end_t: int) -> list[Receipt]:
        """START at ``start_t``, a TICK every interval, END at ``end_t`` (``served_ms`` since the START)."""
        out, seq, t = [], 0, start_t
        while True:
            kind = ReceiptKind.START if seq == 0 else ReceiptKind.END if t >= end_t else ReceiptKind.TICK
            out.append(self.receipt(lease_id, nonce, kind, seq, t, t - start_t))
            if kind is ReceiptKind.END:
                return out
            seq, t = seq + 1, min(t + INTERVAL_MS, end_t)


@dataclass
class Service:
    leases: LeaseService
    db: Database
    billing: Billing
    clock: Clock
    hub: StubHub
    registry: StubRegistry
    phone: Phone
    price: int
    alive: list[tuple[str, int]]

    async def lease(self, minutes: int, *, status: LeaseStatus = LeaseStatus.ACTIVE,
                    renter: tuple[str, str] = (ACCOUNT, RENTER_REF), alloc: str = "filter") -> LiveLease:
        """A lease of ``minutes`` that went active at T0 + 450 (provisioned at T0), with its reservation."""
        lease_id, reserve = new_lease_id(), minutes * self.price
        account_id, renter_ref = renter
        async with self.db.transaction() as tx:
            funding = await self.billing.reserve(tx, account_id, lease_id, reserve)
            active = status is LeaseStatus.ACTIVE
            rec = LeaseRecord(
                lease_id=lease_id, account_id=account_id, renter_ref=renter_ref, device_pub=self.phone.device_pub,
                miner_hotkey=HOTKEY, identity_spki_hex=self.phone.spki.hex(), status=status.value, model="Pixel 8a",
                demand_class="pixel-8a", country="DE", screen_json=SCREEN.model_dump_json(),
                price_uusd_per_min=self.price, reserved_uusd=reserve, minutes_total=minutes,
                gateway_nonce=new_nonce_hex(), rail=funding.rail.value, rail_ref=funding.rail_ref, alloc=alloc,
                filter_model=None, filter_country=None, filter_android_min=None,
                candidates_json=json.dumps([[self.phone.device_pub, 0]]), created_ms=T0, provision_ms=T0,
                started_ms=T0 + 450 if active else None,
                expires_ms=T0 + 450 + minutes * 60_000 if active else None)
            await tx.insert_lease(rec)
        live = LiveLease(rec=rec)
        self.leases._live[lease_id] = live  # noqa: SLF001
        return live

    def serve(self, live: LiveLease, until_ms: int) -> None:
        """The phone's receipts of ``live`` from T0 + 400 to ``until_ms`` (END included), as accepted."""
        for r in self.phone.session(live.lease_id, live.rec.gateway_nonce, T0 + 400, until_ms):
            live.receipts[r.body.seq] = r

    async def rental(self, reason: EndReason = EndReason.RELEASED, **lease: Any) -> LeaseClosed:
        """A lease (``lease``: see :meth:`lease`) that served one receipt interval and ended ``reason`` 62 s into the
        period."""
        live = await self.lease(5, **lease)
        self.serve(live, T0 + 400 + 61_000)
        live.host_ended.set()
        self.clock.now = T0 + 62_000
        closed = await self.leases.end(live, reason)
        assert closed.leaf is not None and closed.leaf.billed_ms >= INTERVAL_MS
        return closed

    async def device_counts(self, at_ms: int) -> list[tuple[str, int, int, int]]:
        async with self.db.read() as tx:
            return await tx.device_periods(at_ms // self.leases._period_ms)  # noqa: SLF001

    async def stored(self, lease_id: str) -> LeaseRecord:
        async with self.db.read() as tx:
            rec = await tx.lease(lease_id)
        assert rec is not None
        return rec

    async def unmet(self) -> list[tuple[str, str]]:
        async with self.db.read() as tx:
            return [(str(r[0]), str(r[1])) for r in await tx.all(
                "SELECT demand_class, renter FROM demand_events WHERE kind='unmet' ORDER BY demand_class")]


@pytest.fixture
async def service(tmp_path: Path) -> AsyncIterator[Service]:
    settings = Settings(network=Network.MOCK, profile=Profile.PROD, data_dir=tmp_path,
                        timing_overrides={"end_receipt_timeout_s": 0.2})
    db = Database(tmp_path / "gateway.sqlite3")
    await db.open()
    clock = Clock(T0)
    billing = Billing(db, settings.economics, clock, [Rail.FAKE])
    async with db.transaction() as tx:
        await tx.execute("INSERT INTO accounts(account_id, renter_ref, created_ms) VALUES(?, ?, ?)",
                         (ACCOUNT, RENTER_REF, T0))
        await billing.credit(tx, ACCOUNT, Rail.FAKE, 100_000_000, "topup-1", "topup-1")
        await tx.execute("INSERT INTO accounts(account_id, renter_ref, created_ms) VALUES(?, ?, ?)",
                         (OTHER_ACCOUNT, OTHER_RENTER_REF, T0))
        await billing.credit(tx, OTHER_ACCOUNT, Rail.FAKE, 100_000_000, "topup-2", "topup-2")
    hub = StubHub()
    key = p256.generate_private_key()
    phone = Phone(key, p256.spki_der_of(key.public_key()))
    registry = StubRegistry([StubDevice(phone.device_pub, identity_spki_der=phone.spki, free=False)])
    alive: list[tuple[str, int]] = []
    leases = LeaseService(settings, db, registry, hub, billing, StubStreams(), clock,  # type: ignore[arg-type]
                          b"p" * 32, TaskSupervisor(), on_alive=lambda pub, now: alive.append((pub, now)))
    yield Service(leases, db, billing, clock, hub, registry, phone, settings.economics.price_uusd_per_min, alive)
    await db.close()


def host_of(miner_hotkey: str = HOTKEY) -> Any:
    """The hub socket a message came from (the lease service reads only its miner hotkey)."""
    return SimpleNamespace(miner_hotkey=miner_hotkey)


async def ended(live: LiveLease) -> LeaseClosed:
    """The ending the timers or a hub event started."""
    await until(lambda: live.closing is not None)
    assert live.closing is not None
    return await live.closing


@pytest.mark.parametrize("late_ms", [0, 40, 150])
async def test_a_day_long_lease_released_after_its_expiry_bills_the_paid_day(service: Service, late_ms: int) -> None:
    """PB-4: released between expires_ms and the next expiry tick, a 24 h lease used to fail its leaf (billed_ms over
    24 h) and be charged nothing. The stop is the paid expiry for every end reason."""
    live = await service.lease(MAX_LEASE_MINUTES)
    rec = live.rec
    assert rec.expires_ms is not None
    stop = rec.expires_ms + late_ms
    for r in service.phone.session(rec.lease_id, rec.gateway_nonce, T0 + 400, stop + 250):  # the phone's clock
        live.receipts[r.body.seq] = r
    live.host_ended.set()  # the END receipt is in
    service.clock.now = stop
    closed = await service.leases.end(live, EndReason.RELEASED)
    assert closed.leaf is not None
    assert closed.leaf.billed_ms == MAX_LEASE_MINUTES * 60_000 == 86_400_000
    assert closed.lease.cost_uusd == 43_200_000 == rec.reserved_uusd
    assert (await service.billing.balance(ACCOUNT)).balance_uusd == 100_000_000 - 43_200_000


async def test_a_short_lease_is_never_charged_beyond_its_reservation(service: Service) -> None:
    live = await service.lease(1)
    rec = live.rec
    assert rec.expires_ms is not None
    stop = rec.expires_ms + 150  # before the 0.2 s expiry timer
    for r in service.phone.session(rec.lease_id, rec.gateway_nonce, T0 + 400, stop + 250):
        live.receipts[r.body.seq] = r
    live.host_ended.set()
    service.clock.now = stop
    closed = await service.leases.end(live, EndReason.RELEASED)
    assert closed.leaf is not None and closed.leaf.billed_ms == 60_000
    assert closed.lease.cost_uusd == rec.reserved_uusd == 30_000
    persisted = await service.stored(rec.lease_id)
    assert (persisted.stop_ms, persisted.stop_reason) == (rec.expires_ms, "released")


@pytest.fixture
def verify_calls(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[int]]:
    calls: list[int] = []
    original = p256.verify

    def counting(key: Any, message: bytes, signature: bytes) -> bool:
        calls.append(1)
        return original(key, message, signature)

    monkeypatch.setattr(p256, "verify", counting)
    yield calls


async def test_each_receipt_is_verified_once_as_it_arrives(service: Service, verify_calls: list[int]) -> None:
    """ROB-16: a new receipt is checked against the last accepted one only, so a day-long lease costs one signature
    check per receipt instead of re-verifying every earlier receipt each time (quadratic)."""
    live = await service.lease(240)
    rec = live.rec
    start = T0 + 400
    live.receipts[0] = service.phone.receipt(rec.lease_id, rec.gateway_nonce, ReceiptKind.START, 0, start, 0)
    count = 120
    for seq in range(1, count + 1):
        t = start + seq * INTERVAL_MS
        service.clock.now = t + 100
        tick = service.phone.receipt(rec.lease_id, rec.gateway_nonce, ReceiptKind.TICK, seq, t, t - start)
        assert await service.leases._accept_receipt(live, tick)  # noqa: SLF001
    assert len(verify_calls) == count
    late = service.phone.receipt(rec.lease_id, rec.gateway_nonce, ReceiptKind.TICK, count + 2, t + 60_000, 0)
    assert not await service.leases._accept_receipt(live, late)  # noqa: SLF001 - a gap in seq: refused unverified
    assert len(verify_calls) == count and len(live.receipts) == count + 1


async def test_a_restart_during_provisioning_is_not_the_phones_failure(service: Service) -> None:
    """A lease the gateway's own restart cut off in provisioning ends gateway_shutdown: no failure of the phone, and
    (billing nothing) no lease of it either. A session the phone refused is a failure."""
    cut_off = [await service.lease(5, status=LeaseStatus.PROVISIONING) for _ in range(2)]
    service.leases._live.clear()  # noqa: SLF001 - a new process: recover() loads both from the database
    await service.leases.recover(None)
    ended_recs = [await service.stored(live.lease_id) for live in cut_off]
    assert [(rec.status, rec.end_reason) for rec in ended_recs] == [("failed", "gateway_shutdown")] * 2
    assert await service.device_counts(T0) == []
    failing = await service.lease(5, status=LeaseStatus.PROVISIONING)
    await service.leases._fail(failing, "the phone refused the session")  # noqa: SLF001
    assert await service.device_counts(T0) == [(service.phone.device_pub, 0, 1, 1)]


# ---------------------------------------------------------------------------------------------- end reasons


@pytest.mark.parametrize(("reported", "ends", "fault"), [
    (EndReason.RELEASED, EndReason.HOST_ERROR, "bad_end_reason"),
    (EndReason.GATEWAY_SHUTDOWN, EndReason.HOST_ERROR, "bad_end_reason"),
    (EndReason.INSUFFICIENT_FUNDS, EndReason.HOST_ERROR, "bad_end_reason"),
    (EndReason.PROVISIONING_FAILED, EndReason.HOST_ERROR, "bad_end_reason"),
    (EndReason.EXPIRED, EndReason.HOST_ERROR, "early_expiry"),  # minutes before the lease's expiry
    (EndReason.DEVICE_LOST, EndReason.DEVICE_LOST, None),
    (EndReason.HOST_ERROR, EndReason.HOST_ERROR, None),
])
async def test_a_host_ending_a_lease_on_its_own_chooses_only_its_own_reasons(
        service: Service, reported: EndReason, ends: EndReason, fault: str | None) -> None:
    """INC-ECO-4, protocol NEW-1 (J.3): an active lease a host ends on its own ends with the host's reason only if it
    is one a host may report (device_lost, host_error, an expiry at the lease's expiry); anything else is a host
    fault and ends host_error. Every one of them is the phone's failure (device_lost too)."""
    live = await service.lease(5)
    service.serve(live, T0 + 400 + 61_000)
    service.clock.now = T0 + 62_000
    faults = {name: HOST_FAULTS.value(reason=name) for name in ("bad_end_reason", "early_expiry")}
    await service.leases.on_lease_ended(host_of(), LeaseEnded(lease_id=live.lease_id, reason=reported, last_seq=2))
    closed = await ended(live)
    assert closed.lease.end_reason is ends
    assert (await service.stored(live.lease_id)).stop_reason == ends.value
    assert await service.device_counts(T0) == [(service.phone.device_pub, 0, 1, 1)]
    assert {name: HOST_FAULTS.value(reason=name) - before for name, before in faults.items()} == {
        "bad_end_reason": int(fault == "bad_end_reason"), "early_expiry": int(fault == "early_expiry")}


async def test_expiries_and_releases_are_no_failures(service: Service) -> None:
    """A host's EXPIRED at the lease's expiry (within the clock tolerance) stands; a renter's release keeps its reason
    when the host echoes it; the gateway's own expiry timer. None is a failure or a host fault, and the three leases
    of one renter count as one lease of the phone."""
    faults = (HOST_FAULTS.value(reason="early_expiry"), HOST_FAULTS.value(reason="bad_end_reason"))
    by_host = await service.lease(2)
    service.serve(by_host, T0 + 400 + 61_000)
    assert by_host.rec.expires_ms is not None
    service.clock.now = by_host.rec.expires_ms - 4_000  # inside the 5 s tolerance
    await service.leases.on_lease_ended(host_of(), LeaseEnded(lease_id=by_host.lease_id, reason=EndReason.EXPIRED,
                                                              last_seq=2))
    assert (await ended(by_host)).lease.end_reason is EndReason.EXPIRED

    released = await service.lease(2)
    service.serve(released, T0 + 400 + 61_000)
    service.clock.now = T0 + 70_000
    ending = asyncio.create_task(service.leases.end(released, EndReason.RELEASED))
    await until(lambda: any(isinstance(m, LeaseStop) and m.lease_id == released.lease_id for m in service.hub.sent))
    await service.leases.on_lease_ended(host_of(), LeaseEnded(lease_id=released.lease_id,
                                                              reason=EndReason.RELEASED, last_seq=2))
    assert (await ending).lease.end_reason is EndReason.RELEASED

    timed_out = await service.lease(1)
    service.serve(timed_out, T0 + 400 + 61_000)
    timed_out.host_ended.set()
    assert timed_out.rec.expires_ms is not None
    service.clock.now = timed_out.rec.expires_ms + 10
    service.leases.check_timers()
    assert (await ended(timed_out)).lease.end_reason is EndReason.EXPIRED
    assert await service.device_counts(T0) == [(service.phone.device_pub, 0, 1, 0)]
    assert (HOST_FAULTS.value(reason="early_expiry"), HOST_FAULTS.value(reason="bad_end_reason")) == faults


async def test_only_failures_and_leases_that_billed_an_interval_count(service: Service) -> None:
    """ECO2-2 (J.2): a lease released right after it started (billed under one receipt interval) counts nowhere, so
    free self-rentals cannot dilute a phone's failures; one that billed an interval counts as a lease; a failure
    always counts."""
    quick = await service.lease(5)
    quick.receipts[0] = service.phone.receipt(quick.lease_id, quick.rec.gateway_nonce, ReceiptKind.START, 0,
                                              T0 + 400, 0)
    quick.host_ended.set()
    service.clock.now = T0 + 550  # 100 ms after it became active
    closed = await service.leases.end(quick, EndReason.RELEASED)
    assert closed.leaf is not None and closed.leaf.billed_ms < INTERVAL_MS
    assert await service.device_counts(T0) == []
    used = await service.lease(5)
    service.serve(used, T0 + 400 + 61_000)
    used.host_ended.set()
    service.clock.now = T0 + 62_000
    closed = await service.leases.end(used, EndReason.RELEASED)
    assert closed.leaf is not None and closed.leaf.billed_ms >= INTERVAL_MS
    assert await service.device_counts(T0) == [(service.phone.device_pub, 0, 1, 0)]
    refused = await service.lease(5, status=LeaseStatus.PROVISIONING)
    await service.leases.on_lease_ended(host_of(), LeaseEnded(lease_id=refused.lease_id, reason=EndReason.HOST_ERROR,
                                                              last_seq=0))
    assert await service.device_counts(T0) == [(service.phone.device_pub, 0, 2, 1)]


async def test_paid_self_rentals_cannot_wash_a_phones_failures(service: Service) -> None:
    """R4 E2 (amends J.2): r_real = (ok + 10) / (total + 10) rises with every counted success, so a miner whose phone
    failed real renters used to rent it back for one paid receipt interval at a time (5 failures of 10 leases: r =
    15/20; 35 such rentals more: r = 50/55, the usage gate open again). A lease that did not fail counts only if it
    billed an interval, was allocated by filter and is its renter's first such lease on the phone in the period."""
    pub = service.phone.device_pub
    for _ in range(3):  # the phone fails three leases: every failure counts, whoever rented and however
        await service.rental(EndReason.HOST_ERROR)
    await service.rental(EndReason.DEVICE_LOST, alloc="device")
    assert await service.device_counts(T0) == [(pub, 0, 4, 4)]
    for _ in range(5):  # its miner rents it back by filter again and again: one success at most
        await service.rental()
    assert await service.device_counts(T0) == [(pub, 0, 5, 4)]
    for _ in range(2):  # naming the phone (as validators' hidden jobs do) counts nowhere
        await service.rental(alloc="device", renter=(OTHER_ACCOUNT, OTHER_RENTER_REF))
    assert await service.device_counts(T0) == [(pub, 0, 5, 4)]
    await service.rental(renter=(OTHER_ACCOUNT, OTHER_RENTER_REF))  # another renter's first lease by filter counts
    await service.rental(renter=(OTHER_ACCOUNT, OTHER_RENTER_REF))
    assert await service.device_counts(T0) == [(pub, 0, 6, 4)]
    rel = reliability_by_device_id(jobs(1, [True] * 3), ECON, {device_id(1): (6 - 4, 6)})[device_id(1)]
    assert rel.r == Fraction(2 + 10, 6 + 10) and not usage_gate_open(rel, ECON)


async def test_a_renters_first_lease_counts_again_in_the_next_period(service: Service) -> None:
    """The one counted lease per renter and phone is per ledger period (a failed lease of the renter is not it)."""
    pub = service.phone.device_pub
    period_ms = service.leases._period_ms  # noqa: SLF001
    await service.rental(EndReason.HOST_ERROR)
    await service.rental()
    await service.rental()
    assert await service.device_counts(T0) == [(pub, 0, 2, 1)]
    late = await service.lease(5)
    service.serve(late, T0 + 400 + 61_000)
    late.host_ended.set()
    service.clock.now = T0 + 62_000
    await service.leases._persist_stop(late, EndReason.RELEASED, None)  # noqa: SLF001 - finalized a period later
    service.clock.now = T0 + period_ms + 5
    await service.leases.end(late, EndReason.RELEASED)
    assert await service.device_counts(T0 + period_ms) == [(pub, 0, 1, 0)]


async def test_another_miners_device_gone_never_touches_a_lease(service: Service) -> None:
    """INC-SEC-1: a DeviceGone counts only from the socket of the lease's own miner hotkey."""
    live = await service.lease(5)
    await service.leases.on_device_gone(host_of(OTHER_HOTKEY), service.phone.device_pub)
    assert live.lost_since_ms is None
    service.clock.now = T0 + 5_000
    await service.leases.on_device_gone(host_of(), service.phone.device_pub)
    assert live.lost_since_ms == T0 + 5_000


# ---------------------------------------------------------------------------------------------- gateway shutdown


@pytest.mark.parametrize("shutting_down", [False, True])
async def test_a_host_socket_closed_by_a_shutdown_fails_no_provisioning_lease(service: Service,
                                                                              shutting_down: bool) -> None:
    """economics NEW-1, PROT2-2 (J.4): uvicorn closes the hub sockets before the lifespan shutdown; once the gateway
    knows it is stopping, a lease still provisioning ends gateway_shutdown (counted nowhere). A host socket that
    closes while the gateway runs fails it as the phone's failure."""
    live = await service.lease(5, status=LeaseStatus.PROVISIONING)
    if shutting_down:
        service.leases.begin_shutdown()
    assert service.leases.shutting_down is shutting_down
    await service.leases.on_host_lost(host_of())
    rec = await service.stored(live.lease_id)
    if shutting_down:
        assert (rec.status, rec.end_reason) == ("failed", "gateway_shutdown")
        assert await service.device_counts(T0) == []
    else:
        assert (rec.status, rec.end_reason) == ("failed", "provisioning_failed")
        assert await service.device_counts(T0) == [(service.phone.device_pub, 0, 1, 1)]


async def test_starts_cut_off_by_a_shutdown_end_gateway_shutdown(service: Service) -> None:
    """J.4: during a shutdown a lease start that cannot be sent, and a provisioning timeout, end gateway_shutdown."""
    service.leases.begin_shutdown()
    service.registry.phones[0].free = True
    lease = await service.leases.create(Account(ACCOUNT, RENTER_REF), LeaseCreate(max_minutes=1))
    assert (lease.status, lease.end_reason) == (LeaseStatus.FAILED, EndReason.GATEWAY_SHUTDOWN)
    stuck = await service.lease(5, status=LeaseStatus.PROVISIONING)
    service.clock.now = T0 + service.leases.provision_timeout_ms + 2_000
    service.leases.check_timers()
    closed = await ended(stuck)
    assert closed.lease.end_reason is EndReason.GATEWAY_SHUTDOWN
    assert await service.device_counts(T0) == []


@pytest.mark.parametrize("how", ["restart", "shutdown"])
async def test_active_leases_the_gateway_ends_after_an_outage_are_no_failure(service: Service, how: str) -> None:
    """J.4: a lease whose host does not come back after a gateway restart, or whose host socket a shutdown closed,
    ends gateway_shutdown after the grace, never device_lost (a failure of the phone)."""
    live = await service.lease(5)
    service.serve(live, T0 + 400 + 91_000)
    if how == "restart":
        async with service.db.transaction() as tx:
            for seq, receipt in live.receipts.items():
                await tx.insert_receipt(live.lease_id, seq, receipt.model_dump_json())
        service.leases._live.clear()  # noqa: SLF001 - a new process
        service.clock.now = T0 + 200_000
        await service.leases.recover(T0 + 100_000)  # down for 100 s, longer than the 30 s grace
        live = service.leases._live[live.lease_id]  # noqa: SLF001
    else:
        service.clock.now = T0 + 100_000
        service.leases.begin_shutdown()
        await service.leases.on_host_lost(host_of())
        service.clock.now = T0 + 131_000
    service.leases.check_timers()
    closed = await ended(live)
    assert closed.lease.end_reason is EndReason.GATEWAY_SHUTDOWN
    assert closed.leaf is not None and closed.leaf.billed_ms == 91_000
    assert await service.device_counts(service.clock.now) == [(service.phone.device_pub, 0, 1, 0)]


@pytest.mark.parametrize("outage", [True, False])
async def test_a_lease_its_host_dropped_during_a_gateway_outage_is_no_failure(service: Service,
                                                                              outage: bool) -> None:
    """R4: a host that comes back without a lease that was waiting for it since a gateway restart gave it up while
    the gateway was away: the lease ends gateway_shutdown, not device_lost. A host that comes back without a lease
    while the gateway ran lost it itself."""
    live = await service.lease(5)
    service.serve(live, T0 + 400 + 61_000)
    if outage:
        async with service.db.transaction() as tx:
            for seq, receipt in live.receipts.items():
                await tx.insert_receipt(live.lease_id, seq, receipt.model_dump_json())
        service.leases._live.clear()  # noqa: SLF001 - a new process
        service.clock.now = T0 + 70_000
        await service.leases.recover(T0 + 65_000)
        live = service.leases._live[live.lease_id]  # noqa: SLF001
    else:
        service.clock.now = T0 + 65_000
        await service.leases.on_host_lost(host_of())
        service.clock.now = T0 + 70_000
    kept = await service.leases.on_hello(host_of(), Hello(miner_hotkey=HOTKEY, host_version="test", boot_ms=1))
    assert kept == []
    closed = await ended(live)
    assert closed.lease.end_reason is (EndReason.GATEWAY_SHUTDOWN if outage else EndReason.DEVICE_LOST)
    assert closed.leaf is not None and closed.leaf.billed_ms == 61_000
    assert await service.device_counts(service.clock.now) == [(service.phone.device_pub, 0, 1, int(not outage))]


# ---------------------------------------------------------------------------------------------- a wedged host


async def test_a_host_that_stops_reading_never_wedges_a_lease(service: Service) -> None:
    """security NEW-1: the LeaseStart send counts against the provisioning timeout and the LeaseStop send is
    bounded, so a host whose socket is wedged neither keeps create() waiting nor an ending from releasing the
    reservation."""
    service.hub.connected, service.hub.hang = True, True
    service.leases.provision_timeout_ms = 300
    service.registry.phones[0].free = True
    began = time.monotonic()
    lease = await asyncio.wait_for(service.leases.create(Account(ACCOUNT, RENTER_REF), LeaseCreate(max_minutes=1)), 2)
    assert time.monotonic() - began < 2
    assert (lease.status, lease.end_reason) == (LeaseStatus.FAILED, EndReason.PROVISIONING_FAILED)
    active = await service.lease(5)
    service.serve(active, T0 + 400 + 61_000)
    service.clock.now = T0 + 62_000
    closed = await asyncio.wait_for(service.leases.end(active, EndReason.RELEASED), 2)
    assert closed.lease.status is LeaseStatus.ENDED and closed.leaf is not None
    assert (await service.billing.balance(ACCOUNT)).reserved_uusd == 0


# ---------------------------------------------------------------------------------------------- liveness


async def test_accepted_starts_and_receipts_prove_the_phone_alive(service: Service) -> None:
    """INC-ECO-2: every accepted LeaseReady and receipt calls on_alive(device_pub, now); a refused one does not."""
    live = await service.lease(5, status=LeaseStatus.PROVISIONING)
    pub, nonce = service.phone.device_pub, live.rec.gateway_nonce
    service.clock.now = T0 + 450
    start = service.phone.receipt(live.lease_id, nonce, ReceiptKind.START, 0, T0 + 400, 0)
    await service.leases.on_lease_ready(host_of(), LeaseReady(lease_id=live.lease_id, device_pub=pub, screen=SCREEN,
                                                              start_receipt=start))
    assert live.status is LeaseStatus.ACTIVE and service.alive == [(pub, T0 + 450)]
    service.clock.now = T0 + 60_500
    tick = service.phone.receipt(live.lease_id, nonce, ReceiptKind.TICK, 1, T0 + 60_400, 60_000)
    assert await service.leases._accept_receipt(live, tick)  # noqa: SLF001
    gap = service.phone.receipt(live.lease_id, nonce, ReceiptKind.TICK, 3, T0 + 60_400, 60_000)
    assert not await service.leases._accept_receipt(live, gap)  # noqa: SLF001
    assert service.alive == [(pub, T0 + 450), (pub, T0 + 60_500)]


# ---------------------------------------------------------------------------------------------- demand and limits


async def _ask(service: Service, account: Account, model: str) -> None:
    with pytest.raises(ApiError) as refused:
        await service.leases.create(account, LeaseCreate(model=model, max_minutes=1))
    assert refused.value.code is ErrorCode.NO_DEVICE_AVAILABLE


async def test_unmet_demand_needs_an_attested_model_short_of_phones_for_a_while(service: Service) -> None:
    """INC-PB-7, ECO2-4 (O): a model no owned phone attests is never unmet demand (made-up slugs cannot grow the
    headers), and a model counts unmet only once it has had no rentable phone for SOLD_OUT_MIN_MS."""
    renter = Account(ACCOUNT, RENTER_REF)
    service.registry.phones.append(StubDevice("9" * 64, "pixel-9"))
    service.clock.now = T0 + DAY_MS + 1_000  # the renter's top-up is a day old: it has paid before
    service.leases.check_timers()  # pixel-8a is attested but leased, pixel-9 rentable
    await _ask(service, renter, "pixel-10")
    await _ask(service, renter, "pixel-8a")
    assert await service.unmet() == []
    service.clock.now += lease_module.SOLD_OUT_MIN_MS - 1_000
    await _ask(service, renter, "pixel-8a")
    assert await service.unmet() == []
    service.clock.now += 1_000
    await _ask(service, renter, "pixel-10")
    await _ask(service, renter, "pixel-8a")
    assert [cls for cls, _renter in await service.unmet()] == ["pixel-8a"]


async def test_a_class_held_a_moment_and_renters_who_never_paid_add_no_demand(service: Service) -> None:
    """ECO2-4: a phone allocated by device_pub marks its class rentable at that moment, so holding every phone of a
    class briefly makes no shortage; and a renter without paid history (no charged lease, no credit a day old) never
    counts unmet."""
    held = StubDevice("8" * 64, "pixel-9", identity_spki_der=service.phone.spki)
    service.registry.phones.append(held)
    renter = Account(ACCOUNT, RENTER_REF)
    service.clock.now = T0 + DAY_MS
    service.leases.check_timers()  # pixel-9 rentable now; no sample after this
    service.clock.now += 40_000
    lease = await service.leases.create(renter, LeaseCreate(device_pub=held.device_pub, max_minutes=1))
    assert lease.status is LeaseStatus.FAILED  # its host is away; the phone was allocated all the same
    held.free = False  # held by someone's lease from now on
    service.clock.now += 1_000
    await _ask(service, renter, "pixel-9")
    assert await service.unmet() == []
    service.clock.now += lease_module.SOLD_OUT_MIN_MS
    sybil = Account("acct_" + "2" * 16, "s" * 16)
    async with service.db.transaction() as tx:
        await tx.execute("INSERT INTO accounts(account_id, renter_ref, created_ms) VALUES(?, ?, ?)",
                         (sybil.account_id, sybil.renter_ref, service.clock.now))
        await service.billing.credit(tx, sybil.account_id, Rail.FAKE, 1_000_000, "topup-2", "topup-2")
    await _ask(service, sybil, "pixel-9")
    assert await service.unmet() == []
    await _ask(service, renter, "pixel-9")
    assert [cls for cls, _renter in await service.unmet()] == ["pixel-9"]


async def test_a_renter_counts_unmet_for_at_most_four_classes_per_period(service: Service) -> None:
    renter = Account(ACCOUNT, RENTER_REF)
    models = ["pixel-6", "pixel-7", "pixel-8", "pixel-9", "pixel-10"]
    service.registry.phones += [StubDevice(f"{i:064x}", model, free=False) for i, model in enumerate(models, 1)]
    service.clock.now = T0 + DAY_MS
    service.leases.check_timers()
    service.clock.now += lease_module.SOLD_OUT_MIN_MS
    for model in models:
        await _ask(service, renter, model)
    assert [cls for cls, _renter in await service.unmet()] == sorted(models[:4])
    await _ask(service, renter, models[0])  # one it already counts for: unchanged
    assert len(await service.unmet()) == lease_module.MAX_UNMET_CLASSES == 4


async def test_lease_requests_are_rate_limited_per_account(service: Service) -> None:
    """INC-PB-7: LeaseService.create (REST and MCP alike) takes CREATE_BURST requests at once per account, then
    CREATE_RATE_PER_S; other accounts are not affected."""
    renter = Account(ACCOUNT, RENTER_REF)
    for _ in range(lease_module.CREATE_BURST):
        await _ask(service, renter, "pixel-10")
    with pytest.raises(ApiError) as limited:
        await service.leases.create(renter, LeaseCreate(model="pixel-10", max_minutes=1))
    assert limited.value.code is ErrorCode.RATE_LIMITED
    await _ask(service, Account("acct_" + "3" * 16, "t" * 16), "pixel-10")
