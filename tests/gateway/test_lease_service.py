"""The lease service on its own (real database and billing, stub hub, registry and streams): billing at the paid
expiry, receipt checks on arrival, and what a restart counts against a phone."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from spare.config import Network, Profile, Settings
from spare.crypto import p256
from spare.gateway.billing import Billing
from spare.gateway.db import Database, LeaseRecord
from spare.gateway.leases import LeaseService, LiveLease
from spare.gateway.util import TaskSupervisor
from spare.protocol.attest import device_pub_from_spki
from spare.protocol.common import WireModel, b64e, new_lease_id, new_nonce_hex
from spare.protocol.devices import ScreenInfo
from spare.protocol.leases import MAX_LEASE_MINUTES, EndReason, LeaseStatus
from spare.protocol.ledger import Rail
from spare.protocol.receipts import Receipt, ReceiptBody, ReceiptKind, receipt_preimage

HOTKEY = "5GNJqTPyNqANBkUVMN1LPPrxXnFouWXoe2wNSmmEoLctxiZY"
ACCOUNT = "acct_" + "1" * 16
T0 = 1_800_000_000_000
INTERVAL_MS = 60_000  # the prod receipt interval


class StubHub:
    def __init__(self) -> None:
        self.sent: list[WireModel] = []

    async def send_to(self, miner_hotkey: str, message: WireModel) -> bool:
        self.sent.append(message)
        return False


class StubRegistry:
    def mark_free(self, device_pub: str, lease_id: str, at_ms: int) -> None: ...

    def mark_leased(self, device_pub: str, lease_id: str) -> None: ...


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
    phone: Phone
    price: int

    async def lease(self, minutes: int, *, status: LeaseStatus = LeaseStatus.ACTIVE) -> LiveLease:
        """A lease of ``minutes`` that went active at T0 + 450 (provisioned at T0), with its reservation."""
        lease_id, reserve = new_lease_id(), minutes * self.price
        async with self.db.transaction() as tx:
            funding = await self.billing.reserve(tx, ACCOUNT, lease_id, reserve)
            active = status is LeaseStatus.ACTIVE
            rec = LeaseRecord(
                lease_id=lease_id, account_id=ACCOUNT, renter_ref="r" * 16, device_pub=self.phone.device_pub,
                miner_hotkey=HOTKEY, identity_spki_hex=self.phone.spki.hex(), status=status.value, model="Pixel 8a",
                demand_class="pixel-8a", country="DE",
                screen_json=ScreenInfo(width=1080, height=2400, density_dpi=420).model_dump_json(),
                price_uusd_per_min=self.price, reserved_uusd=reserve, minutes_total=minutes,
                gateway_nonce=new_nonce_hex(), rail=funding.rail.value, rail_ref=funding.rail_ref, alloc="filter",
                filter_model=None, filter_country=None, filter_android_min=None,
                candidates_json=json.dumps([[self.phone.device_pub, 0]]), created_ms=T0, provision_ms=T0,
                started_ms=T0 + 450 if active else None,
                expires_ms=T0 + 450 + minutes * 60_000 if active else None)
            await tx.insert_lease(rec)
        live = LiveLease(rec=rec)
        self.leases._live[lease_id] = live  # noqa: SLF001
        return live

    async def device_counts(self, at_ms: int) -> list[tuple[str, int, int, int]]:
        async with self.db.read() as tx:
            return await tx.device_periods(at_ms // self.leases._period_ms)  # noqa: SLF001


@pytest.fixture
async def service(tmp_path: Path) -> AsyncIterator[Service]:
    settings = Settings(network=Network.MOCK, profile=Profile.PROD, data_dir=tmp_path)
    db = Database(tmp_path / "gateway.sqlite3")
    await db.open()
    clock = Clock(T0)
    billing = Billing(db, settings.economics, clock, [Rail.FAKE])
    async with db.transaction() as tx:
        await tx.execute("INSERT INTO accounts(account_id, renter_ref, created_ms) VALUES(?, ?, ?)",
                         (ACCOUNT, "r" * 16, T0))
        await billing.credit(tx, ACCOUNT, Rail.FAKE, 100_000_000, "topup-1", "topup-1")
    hub = StubHub()
    leases = LeaseService(settings, db, StubRegistry(), hub, billing, StubStreams(), clock,  # type: ignore[arg-type]
                          b"p" * 32, TaskSupervisor())
    key = p256.generate_private_key()
    yield Service(leases, db, billing, clock, hub, Phone(key, p256.spki_der_of(key.public_key())),
                  settings.economics.price_uusd_per_min)
    await db.close()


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
    async with service.db.read() as tx:
        persisted = await tx.lease(rec.lease_id)
    assert persisted is not None and (persisted.stop_ms, persisted.stop_reason) == (rec.expires_ms, "released")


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
    """Lease ends count on their phone per period (leases, and failures: provisioning_failed or host_error). A lease
    the gateway's own restart cut off in provisioning ends gateway_shutdown and is no failure of the phone."""
    cut_off = [await service.lease(5, status=LeaseStatus.PROVISIONING) for _ in range(2)]
    service.leases._live.clear()  # noqa: SLF001 - a new process: recover() loads both from the database
    await service.leases.recover(None)
    async with service.db.read() as tx:
        ended = [await tx.lease(live.lease_id) for live in cut_off]
    assert [(rec.status, rec.end_reason) for rec in ended if rec is not None] == [("failed", "gateway_shutdown")] * 2
    assert await service.device_counts(T0) == [(service.phone.device_pub, 0, 2, 0)]
    failing = await service.lease(5, status=LeaseStatus.PROVISIONING)
    await service.leases._fail(failing, "the phone refused the session")  # noqa: SLF001
    assert await service.device_counts(T0) == [(service.phone.device_pub, 0, 3, 1)]
