"""The hub link end to end: a MinerHost with simulated phones against a fake gateway hub on a fake chain."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from websockets.asyncio.server import ServerConnection

from spare.chain.fake import FakeChain, wall_clock_ms
from spare.crypto import p256
from spare.miner.host import MinerHost
from spare.miner.metrics import MinerMetrics
from spare.phones.sim import SimPhone
from spare.protocol.attest import nonce_preimage
from spare.protocol.common import WireModel, b64d, new_lease_id, new_nonce_hex
from spare.protocol.hub import (
    Ack,
    ActionCommand,
    ActionDone,
    BundlePush,
    DeviceUpdate,
    Hello,
    LeaseEnded,
    LeaseExpiry,
    LeaseFailed,
    LeaseReady,
    LeaseStart,
    LeaseStop,
    NonceSigned,
    Ping,
    Pong,
    ReceiptPush,
    SignNonce,
    StreamControl,
)
from spare.protocol.leases import ActionError, ActionType, EndReason, ScreenshotAction, TapAction
from spare.protocol.receipts import ReceiptKind, receipt_preimage

from .helpers import (
    GATEWAY,
    MINER,
    VALIDATOR_A,
    FakeGateway,
    host_options,
    make_host,
    outbox_empty,
    sim_phones,
    until,
)

Net = tuple[FakeChain, int]


@pytest.fixture
async def host(tmp_path: Path, net: Net, gateway: FakeGateway) -> AsyncIterator[MinerHost]:
    chain, netuid = net
    h = make_host(tmp_path / "miner", chain, netuid, gateway.url, sim_phones(tmp_path / "phones"))
    await h.start()
    try:
        await h.hub.wait_connected(10)
        yield h
    finally:
        await h.stop()


def pubs(host: MinerHost) -> list[str]:
    return [p.device_pub for p in host.fleet.ready() if p.device_pub]


def spki_of(host: MinerHost, device_pub: str) -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    phone = host.fleet.by_pub(device_pub)
    assert phone is not None
    leaf = x509.load_der_x509_certificate(phone.identity_chain[0])
    return leaf.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def receipt_ok(host: MinerHost, receipt) -> bool:  # noqa: ANN001
    return p256.verify(spki_of(host, receipt.body.device_pub), receipt_preimage(receipt.body), b64d(receipt.sig))


async def test_hello_and_welcome(host: MinerHost, gateway: FakeGateway) -> None:
    hello = await gateway.wait_hellos(1)
    assert hello.miner_hotkey == MINER.hotkey_ss58
    assert gateway.received.callers == [MINER.hotkey_ss58]
    assert {d.device_pub for d in hello.devices} == set(pubs(host))
    assert len(hello.devices) == 2 and hello.open_leases == []
    assert all(d.status.value == "available" for d in hello.devices)
    assert host.hub.welcome is not None and host.hub.welcome.gateway_hotkey == GATEWAY.hotkey_ss58
    assert host.hub.status().state.value == "connected"


async def test_lease_lifecycle_with_receipts(host: MinerHost, gateway: FakeGateway) -> None:
    device = pubs(host)[0]
    start = await gateway.start_lease(device)
    (ready,) = await gateway.wait_for(LeaseReady)
    assert ready.lease_id == start.lease_id and ready.device_pub == device
    body = ready.start_receipt.body
    assert body.kind is ReceiptKind.START and body.seq == 0 and body.gateway_nonce == start.gateway_nonce
    assert body.miner_hotkey == MINER.hotkey_ss58 and receipt_ok(host, ready.start_receipt)
    updates = await gateway.wait_for(DeviceUpdate, lambda m: m.device.status.value == "leased")
    assert updates[-1].device.device_pub == device

    ticks = await gateway.wait_for(ReceiptPush, lambda m: m.lease_id == start.lease_id, count=3)
    seqs = [t.receipt.body.seq for t in ticks]
    assert seqs[:3] == [1, 2, 3]
    assert all(t.receipt.body.kind is ReceiptKind.TICK and receipt_ok(host, t.receipt) for t in ticks)
    served = [t.receipt.body.served_ms for t in ticks]
    assert served == sorted(served)

    await gateway.send(LeaseStop(lease_id=start.lease_id, reason=EndReason.RELEASED))
    (ended,) = await gateway.wait_for(LeaseEnded)
    assert ended.reason is EndReason.RELEASED
    assert ended.end_receipt is not None and ended.end_receipt.body.kind is ReceiptKind.END
    assert ended.last_seq == ended.end_receipt.body.seq and receipt_ok(host, ended.end_receipt)
    assert ended.last_seq > max(seqs)
    await gateway.wait_for(DeviceUpdate, lambda m: m.device.status.value == "available")
    # every receipt reached the gateway once and the outbox drains completely
    all_seqs = sorted(r.receipt.body.seq for r in gateway.receipts(start.lease_id))
    assert all_seqs == list(range(1, len(all_seqs) + 1))
    await until(lambda: host.sessions.views() == [])
    await outbox_empty(host)


async def test_actions_with_deadlines(host: MinerHost, gateway: FakeGateway) -> None:
    device = pubs(host)[0]
    start = await gateway.start_lease(device)
    await gateway.wait_for(LeaseReady)
    await gateway.send(ActionCommand(req_id="r1", lease_id=start.lease_id, timeout_ms=5_000,
                                     action=ScreenshotAction(max_size=256)))
    await gateway.send(ActionCommand(req_id="r2", lease_id=start.lease_id, timeout_ms=5_000,
                                     action=TapAction(x=10, y=10)))
    done = {d.req_id: d for d in await gateway.wait_for(ActionDone, count=2)}
    shot = done["r1"].result
    assert shot.ok and shot.action is ActionType.SCREENSHOT and shot.image_jpeg_b64
    assert b64d(shot.image_jpeg_b64)[:2] == b"\xff\xd8" and shot.screenshot is not None
    assert done["r2"].result.ok

    # a deadline shorter than the phone's action latency answers TIMEOUT
    slow = ActionCommand(req_id="r3", lease_id=start.lease_id, timeout_ms=1, action=ScreenshotAction())
    await gateway.send(slow)
    (late,) = await gateway.wait_for(ActionDone, lambda m: m.req_id == "r3")
    assert not late.result.ok and late.result.error_code is ActionError.TIMEOUT

    # an action for a lease the host does not run
    stray = ActionCommand(req_id="r4", lease_id=new_lease_id(), timeout_ms=1_000, action=TapAction(x=1, y=1))
    await gateway.send(stray)
    (unknown,) = await gateway.wait_for(ActionDone, lambda m: m.req_id == "r4")
    assert unknown.result.error_code is ActionError.NOT_IN_SESSION


async def test_nonce_signing_on_the_hub(host: MinerHost, gateway: FakeGateway) -> None:
    device = pubs(host)[0]
    nonce = new_nonce_hex()
    await gateway.send(SignNonce(req_id="n1", device_pub=device, nonce=nonce, validator_hotkey=VALIDATOR_A.hotkey_ss58))
    await gateway.send(SignNonce(req_id="n2", device_pub="ab" * 32, nonce=nonce,
                                 validator_hotkey=VALIDATOR_A.hotkey_ss58))
    answers = {a.req_id: a for a in await gateway.wait_for(NonceSigned, count=2)}
    good = answers["n1"]
    assert good.error is None and good.signature is not None
    assert p256.verify(spki_of(host, device), nonce_preimage(nonce, VALIDATOR_A.hotkey_ss58, device),
                       b64d(good.signature))
    assert answers["n2"].signature is None and answers["n2"].error == "unknown_device"


async def test_frames_follow_stream_control(host: MinerHost, gateway: FakeGateway) -> None:
    device = pubs(host)[0]
    start = await gateway.start_lease(device)
    await gateway.wait_for(LeaseReady)
    await gateway.send(StreamControl(lease_id=start.lease_id, enabled=True, fps=10))
    await gateway.wait_frames(3)
    lease_id, t_ms, jpeg = gateway.received.frames[0]
    assert lease_id == start.lease_id and jpeg[:2] == b"\xff\xd8"
    assert abs(t_ms - wall_clock_ms()) < 5_000
    await gateway.send(StreamControl(lease_id=start.lease_id, enabled=False))
    await asyncio.sleep(0.3)
    count = len(gateway.received.frames)
    await asyncio.sleep(0.4)
    assert len(gateway.received.frames) == count


async def test_ping_pong_and_clock_offset(host: MinerHost, gateway: FakeGateway) -> None:
    skew = 30_000
    for i in range(5):
        await gateway.send(Ping(t_ms=wall_clock_ms() + skew + i))
    pongs = await gateway.wait_for(Pong, count=5)
    assert [p.echo_t_ms for p in pongs][-1] >= wall_clock_ms() + skew - 10_000
    assert abs(host.clock.offset_ms - skew) < 1_000


async def test_expiry_ends_the_lease(host: MinerHost, gateway: FakeGateway) -> None:
    device = pubs(host)[0]
    start = LeaseStart(lease_id=new_lease_id(), device_pub=device, gateway_nonce=new_nonce_hex(),
                       expires_ms=wall_clock_ms() + 300)
    gateway.leases.add(start.lease_id)
    await gateway.send(start)
    await gateway.wait_for(LeaseReady)
    # grace = Welcome.lease_reconnect_grace_ms (1 s): the host hard-stops at expires_ms + grace
    (ended,) = await gateway.wait_for(LeaseEnded, within=10)
    assert ended.reason is EndReason.EXPIRED and ended.end_receipt is not None


async def test_extension_keeps_the_lease(host: MinerHost, gateway: FakeGateway) -> None:
    device = pubs(host)[0]
    start = LeaseStart(lease_id=new_lease_id(), device_pub=device, gateway_nonce=new_nonce_hex(),
                       expires_ms=wall_clock_ms() + 200)
    gateway.leases.add(start.lease_id)
    await gateway.send(start)
    await gateway.wait_for(LeaseReady)
    await gateway.send(LeaseExpiry(lease_id=start.lease_id, expires_ms=wall_clock_ms() + 60_000))
    await asyncio.sleep(1.8)
    assert gateway.of_type(LeaseEnded) == []
    row = await host.store.lease(start.lease_id)
    assert row is not None and row.expires_ms > wall_clock_ms() + 50_000


async def test_reboot_ends_the_lease_without_receipt(host: MinerHost, gateway: FakeGateway) -> None:
    device = pubs(host)[0]
    start = await gateway.start_lease(device)
    await gateway.wait_for(LeaseReady)
    await gateway.wait_for(ReceiptPush, lambda m: m.lease_id == start.lease_id)
    phone = host.fleet.by_pub(device)
    assert phone is not None and isinstance(phone.transport, SimPhone)
    phone.transport.agent.reboot()
    (ended,) = await gateway.wait_for(LeaseEnded)
    assert ended.reason is EndReason.DEVICE_LOST and ended.end_receipt is None
    assert ended.last_seq >= 1
    # the phone is usable again afterwards
    again = await gateway.start_lease(device)
    await gateway.wait_for(LeaseReady, lambda m: m.lease_id == again.lease_id)


async def test_lease_failures(host: MinerHost, gateway: FakeGateway) -> None:
    await gateway.start_lease("cd" * 32)
    device = pubs(host)[0]
    first = await gateway.start_lease(device)
    await gateway.wait_for(LeaseReady)
    second = await gateway.start_lease(device)
    failed = await gateway.wait_for(LeaseFailed, count=2)
    errors = {f.lease_id: f.error for f in failed}
    assert errors[second.lease_id] == "device busy"
    assert "unknown device" in errors.values()
    assert first.lease_id not in errors


async def test_bundles_reach_the_gateway(host: MinerHost, gateway: FakeGateway) -> None:
    pushes = await gateway.wait_for(BundlePush, count=2, within=15)
    assert {p.bundle.device_pub for p in pushes} >= set(pubs(host))
    assert all(p.bundle.miner_hotkey == MINER.hotkey_ss58 for p in pushes)


async def test_wrong_receiver_is_rejected(tmp_path: Path, net: Net, gateway: FakeGateway) -> None:
    chain, netuid = net
    h = make_host(tmp_path / "m", chain, netuid, gateway.url, sim_phones(None, 1),
                  gateway_hotkey=VALIDATOR_A.hotkey_ss58)
    await h.start()
    try:
        await until(lambda: gateway.rejected >= 2)
        assert not h.hub.connected and gateway.received.hellos == []
    finally:
        await h.stop()


async def test_wrong_welcome_hotkey_drops_the_link(tmp_path: Path, net: Net, gateway: FakeGateway) -> None:
    chain, netuid = net
    gateway.welcome_hotkey = VALIDATOR_A.hotkey_ss58
    h = make_host(tmp_path / "m", chain, netuid, gateway.url, sim_phones(None, 1))
    await h.start()
    try:
        await gateway.wait_hellos(2)
        assert not h.hub.connected
        assert "another hotkey" in (h.hub.status().last_error or "")
    finally:
        await h.stop()


class EarlyGateway(FakeGateway):
    """A gateway that sends ``early`` (e.g. its liveness Ping) before it answers the Hello with Welcome."""

    def __init__(self, *, netuid: int, early: list[WireModel]) -> None:
        super().__init__(netuid=netuid)
        self.early = early

    async def handshake(self, ws: ServerConnection) -> Hello:
        hello = await self.recv_hello(ws)
        for message in self.early:
            await ws.send(message.model_dump_json())
        await ws.send(self.welcome(hello).model_dump_json())
        return hello


async def test_a_ping_or_ack_before_the_welcome_is_skipped(tmp_path: Path, net: Net) -> None:
    """PROT2-3: the gateway publishes a host's socket before it sends Welcome, so its ping loop (or an Ack) can
    overtake the Welcome; the host skips them instead of failing the handshake. Another message still breaks it."""
    chain, netuid = net
    gateway = EarlyGateway(netuid=netuid, early=[Ping(t_ms=wall_clock_ms()), Ack(outbox_ids=[1]),
                                                 Ping(t_ms=wall_clock_ms())])
    await gateway.start()
    h = make_host(tmp_path / "m", chain, netuid, gateway.url, sim_phones(None, 1))
    try:
        await h.start()
        await h.hub.wait_connected(10)
        await asyncio.sleep(0.3)
        assert h.hub.connected and h.hub.connects == 1 and len(gateway.received.hellos) == 1
        assert gateway.of_type(Pong) == []  # nothing answered before the gateway proved itself
        await h.stop()
        stop = LeaseStop(lease_id=new_lease_id(), reason=EndReason.RELEASED)
        gateway.early = [stop]
        h = make_host(tmp_path / "m2", chain, netuid, gateway.url, sim_phones(None, 1))
        await h.start()
        await gateway.wait_hellos(3)
        assert not h.hub.connected and f"expected welcome, got {stop.type}" in (h.hub.status().last_error or "")
    finally:
        await h.stop()
        await gateway.stop()


async def test_receiver_from_trust_resolver(tmp_path: Path, net: Net, gateway: FakeGateway) -> None:
    chain, netuid = net

    async def resolve() -> str:
        return GATEWAY.hotkey_ss58

    h = MinerHost(host_options(tmp_path / "m", netuid, gateway.url, gateway_hotkey=None), chain, sim_phones(None, 1),
             metrics=MinerMetrics(), trust_resolver=resolve)
    async with h:
        await h.hub.wait_connected(10)
    assert gateway.received.callers == [MINER.hotkey_ss58]


async def test_outbox_rows_wait_for_the_gateways_ack(host: MinerHost, gateway: FakeGateway) -> None:
    """PB-8, ROB-9: the gateway has every message long before it acknowledges it (a pong would have deleted them);
    the host deletes a row only on Ack, and replays what was not acknowledged after reconnecting."""
    gateway.ack_outbox = False
    host.hub._ack_timeout_s = 1.0  # the gateway does not acknowledge: the link is dropped and replayed
    start = await gateway.start_lease(pubs(host)[0])
    await gateway.wait_for(ReceiptPush, lambda m: m.lease_id == start.lease_id, count=3)
    pending = await host.store.pending(limit=100)
    assert {e.kind.value for e in pending} >= {"lease_ready", "receipt"}  # all sent, none forgotten
    assert all(m.outbox_id is not None for m in gateway.of_type(ReceiptPush))
    gateway.ack_outbox = True
    await gateway.wait_hellos(2, within=10)  # no Ack in time: the host reconnected ...
    await gateway.send(LeaseStop(lease_id=start.lease_id, reason=EndReason.RELEASED))
    await gateway.wait_for(LeaseEnded)
    await outbox_empty(host)  # ... replayed, and dropped each row once it was acknowledged
    seqs = sorted({m.receipt.body.seq for m in gateway.receipts(start.lease_id)})
    assert seqs == list(range(1, len(seqs) + 1))


class SlowStartPhone(SimPhone):
    """A phone whose user creation takes ``delay_s`` (a slow phone, or a start queued behind an attestation)."""

    delay_s = 0.0

    async def start_session(self, lease_id: str, gateway_nonce: str, miner_hotkey: str):  # noqa: ANN201
        await asyncio.sleep(self.delay_s)
        return await super().start_session(lease_id, gateway_nonce, miner_hotkey)


async def test_a_stop_during_a_slow_start_ends_the_session(tmp_path: Path, net: Net, gateway: FakeGateway) -> None:
    """PB-3: the gateway gave up while the phone was still starting the session; the session the phone then started
    is ended at once, the gateway gets LeaseFailed (never LeaseReady) and the phone is free again."""
    chain, netuid = net
    (plain,) = sim_phones(None, 1)
    phone = SlowStartPhone(plain.agent)
    phone.delay_s = 0.5
    h = make_host(tmp_path / "miner", chain, netuid, gateway.url, [phone])
    await h.start()
    try:
        await h.hub.wait_connected(10)
        start = await gateway.start_lease(pubs(h)[0])
        await asyncio.sleep(0.1)  # the phone is creating the user
        await gateway.send(LeaseStop(lease_id=start.lease_id, reason=EndReason.PROVISIONING_FAILED))
        (failed,) = await gateway.wait_for(LeaseFailed)
        assert failed.lease_id == start.lease_id and "stopped" in failed.error
        assert gateway.of_type(LeaseReady) == [] and not h.sessions.is_open(start.lease_id)
        assert phone.agent.open_lease_id is None and h.fleet.phones[0].lease_id is None
        phone.delay_s = 0.0
        again = await gateway.start_lease(pubs(h)[0])
        await gateway.wait_for(LeaseReady, lambda m: m.lease_id == again.lease_id)
    finally:
        await h.stop()


class LostAnswerPhone(SimPhone):
    """While ``losing``, the phone signs ticks but their answers are lost on the way back."""

    losing = False
    lost = 0

    async def tick(self, lease_id: str, seq: int):  # noqa: ANN201
        receipt = await super().tick(lease_id, seq)
        if self.losing:
            self.lost += 1
            raise TimeoutError("answer lost after the phone signed")
        return receipt


async def test_a_tick_whose_answer_was_lost_is_fetched_before_the_end(tmp_path: Path, net: Net,
                                                                     gateway: FakeGateway) -> None:
    """PB-2, ROB-8: the phone signed a tick the host never got. Asking again gets the same receipt (no gap), also
    when the lease is stopped before the next tick: the END receipt then follows the fetched tick."""
    chain, netuid = net
    (plain,) = sim_phones(None, 1)
    phone = LostAnswerPhone(plain.agent)
    h = make_host(tmp_path / "miner", chain, netuid, gateway.url, [phone])
    await h.start()
    try:
        await h.hub.wait_connected(10)
        start = await gateway.start_lease(pubs(h)[0])
        await gateway.wait_for(ReceiptPush, lambda m: m.lease_id == start.lease_id, count=2)
        phone.losing = True
        await until(lambda: phone.lost >= 1)
        await asyncio.sleep(0.1)  # the retries of this tick have run out; the next tick is not due yet
        phone.losing = False
        await gateway.send(LeaseStop(lease_id=start.lease_id, reason=EndReason.RELEASED))
        (ended,) = await gateway.wait_for(LeaseEnded)
        assert ended.end_receipt is not None
        seqs = sorted({m.receipt.body.seq for m in gateway.receipts(start.lease_id)})
        assert seqs == list(range(1, ended.end_receipt.body.seq))  # every tick up to the END receipt
    finally:
        await h.stop()
