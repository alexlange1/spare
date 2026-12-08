"""Reconnects, outbox replay, reconciliation and host restarts."""

from __future__ import annotations

import asyncio
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from spare.chain.fake import FakeChain, wall_clock_ms
from spare.config import SimPhoneSpec
from spare.miner.host import MinerHost
from spare.phones.sim import SimAgent, SimPhone
from spare.protocol.common import new_lease_id, new_nonce_hex
from spare.protocol.hub import (
    ActionCommand,
    ActionDone,
    LeaseEnded,
    LeaseReady,
    LeaseStart,
    LeaseStop,
    Ping,
    Pong,
    ReceiptPush,
)
from spare.protocol.leases import EndReason, TapAction
from spare.protocol.receipts import ReceiptKind

from .helpers import SIM_CA, FakeGateway, make_host, outbox_empty, sim_phones, until

Net = tuple[FakeChain, int]


class NonResumingSimPhone(SimPhone):
    """A SimPhone whose transport cannot adopt a session that survived a host restart."""

    async def resume_session(self, lease_id: str) -> bool:
        return False


def first_pub(host: MinerHost) -> str:
    pub = host.fleet.ready()[0].device_pub
    assert pub is not None
    return pub


async def start_host(tmp_path: Path, net: Net, gateway: FakeGateway, phones: list) -> MinerHost:  # noqa: ANN001
    chain, netuid = net
    host = make_host(tmp_path / "miner", chain, netuid, gateway.url, phones)
    await host.start()
    await host.hub.wait_connected(10)
    return host


def seqs_of(gateway: FakeGateway, lease_id: str) -> list[int]:
    return [m.receipt.body.seq for m in gateway.receipts(lease_id)]


async def test_reconnect_replays_the_outbox_without_gaps(tmp_path: Path, net: Net, gateway: FakeGateway) -> None:
    host = await start_host(tmp_path, net, gateway, sim_phones(None, 1))
    try:
        start = await gateway.start_lease(first_pub(host))
        await gateway.wait_for(ReceiptPush, lambda m: m.lease_id == start.lease_id, count=2)
        gateway.accept = False
        await gateway.drop()
        await until(lambda: not host.hub.connected)
        before = len(gateway.receipts(start.lease_id))
        await until(lambda: host.sessions.views()[0].last_seq >= before + 4)
        assert await host.store.outbox_size() >= 3  # buffered while the hub is down
        gateway.accept = True
        hello = await gateway.wait_hellos(2)
        (open_lease,) = hello.open_leases
        assert open_lease.lease_id == start.lease_id and open_lease.last_seq >= before + 4
        await gateway.wait_for(ReceiptPush, lambda m: m.lease_id == start.lease_id, count=before + 4)
        await gateway.send(LeaseStop(lease_id=start.lease_id, reason=EndReason.RELEASED))
        (ended,) = await gateway.wait_for(LeaseEnded)
        seqs = seqs_of(gateway, start.lease_id)
        assert sorted(set(seqs)) == list(range(1, ended.last_seq))  # 1..n-1 ticks, END is n
        duplicates = [s for s, n in Counter(seqs).items() if n > 1]
        assert len(duplicates) <= 1  # at most the batch in flight when the socket died
        await outbox_empty(host)
    finally:
        await host.stop()


async def test_lease_ended_while_away_is_delivered_after_reconnect(tmp_path: Path, net: Net,
                                                                    gateway: FakeGateway) -> None:
    host = await start_host(tmp_path, net, gateway, sim_phones(None, 1))
    try:
        start = LeaseStart(lease_id=new_lease_id(), device_pub=first_pub(host), gateway_nonce=new_nonce_hex(),
                           expires_ms=wall_clock_ms() + 200)
        gateway.leases.add(start.lease_id)
        await gateway.send(start)
        await gateway.wait_for(LeaseReady)
        gateway.accept = False
        await gateway.drop()
        await until(lambda: host.sessions.views() == [], within=10)  # expired (grace 1 s) while the hub is down
        hello_count = len(gateway.received.hellos)
        gateway.accept = True
        hello = await gateway.wait_hellos(hello_count + 1)
        assert [lease.lease_id for lease in hello.open_leases] == [start.lease_id]
        (ended,) = await gateway.wait_for(LeaseEnded)
        assert ended.reason is EndReason.EXPIRED and ended.end_receipt is not None
        await outbox_empty(host)
    finally:
        await host.stop()


async def test_welcome_reconciliation_ends_unknown_sessions(tmp_path: Path, net: Net, gateway: FakeGateway) -> None:
    phones = sim_phones(None, 1)
    host = await start_host(tmp_path, net, gateway, phones)
    try:
        start = await gateway.start_lease(first_pub(host))
        await gateway.wait_for(ReceiptPush, lambda m: m.lease_id == start.lease_id)
        gateway.accept = False
        await gateway.drop()
        gateway.leases.discard(start.lease_id)  # the gateway ended it (DEVICE_LOST after its grace)
        await until(lambda: not host.hub.connected)
        gateway.accept = True
        await gateway.wait_hellos(2)
        await until(lambda: host.sessions.views() == [] and host.hub.connected)
        await outbox_empty(host)
        assert phones[0].agent.open_lease_id is None
        assert gateway.of_type(LeaseEnded) == []
        assert all(conn == 1 for conn, m in gateway.received.messages
                   if getattr(m, "lease_id", None) == start.lease_id)
        # the phone is free again
        again = await gateway.start_lease(first_pub(host))
        await gateway.wait_for(LeaseReady, lambda m: m.lease_id == again.lease_id)
    finally:
        await host.stop()


async def test_a_slow_session_end_at_reconciliation_does_not_silence_the_hub_link(
        tmp_path: Path, net: Net, gateway: FakeGateway, monkeypatch: pytest.MonkeyPatch) -> None:
    """Ending a session the gateway dropped can take the whole end timeout on a slow phone. The host did that before
    it read anything from the new socket, so it answered no ping meanwhile and the gateway dropped it as silent."""
    phones = sim_phones(None, 1)
    host = await start_host(tmp_path, net, gateway, phones)
    try:
        start = await gateway.start_lease(first_pub(host))
        await gateway.wait_for(ReceiptPush, lambda m: m.lease_id == start.lease_id)
        end_on_phone = host.sessions._end_on_phone
        release = asyncio.Event()

        async def slow_end(lease: Any) -> Any:
            await release.wait()
            return await end_on_phone(lease)

        monkeypatch.setattr(host.sessions, "_end_on_phone", slow_end)
        gateway.accept = False
        await gateway.drop()
        gateway.leases.discard(start.lease_id)
        await until(lambda: not host.hub.connected)
        gateway.accept = True
        await gateway.wait_hellos(2)
        await until(lambda: host.hub.connected)  # up although the phone has not ended the session yet
        pongs = len(gateway.of_type(Pong))
        await gateway.send(Ping(t_ms=1))
        await gateway.wait_for(Pong, count=pongs + 1)
        assert phones[0].agent.open_lease_id == start.lease_id
        release.set()
        await until(lambda: host.sessions.views() == [] and phones[0].agent.open_lease_id is None)
        await outbox_empty(host)
        assert gateway.of_type(LeaseEnded) == []
    finally:
        await host.stop()


async def test_restart_keeps_identity(tmp_path: Path, net: Net, gateway: FakeGateway) -> None:
    host = await start_host(tmp_path, net, gateway, sim_phones(tmp_path / "phones", 2))
    first = sorted(d.device_pub for d in (await gateway.wait_hellos(1)).devices)
    await host.stop()
    host = await start_host(tmp_path, net, gateway, sim_phones(tmp_path / "phones", 2))
    try:
        second = sorted(d.device_pub for d in (await gateway.wait_hellos(2)).devices)
        assert first == second and len(first) == 2
        assert gateway.received.hellos[1].boot_ms >= gateway.received.hellos[0].boot_ms
    finally:
        await host.stop()


async def test_restart_ends_a_lease_it_cannot_adopt_with_end_receipt(tmp_path: Path, net: Net,
                                                                     gateway: FakeGateway) -> None:
    agent = SimAgent(SimPhoneSpec(index=0, seed=7, action_latency_ms=5), SIM_CA, state_dir=tmp_path / "p0")
    phones = [NonResumingSimPhone(agent)]
    host = await start_host(tmp_path, net, gateway, phones)
    start = await gateway.start_lease(first_pub(host))
    await gateway.wait_for(ReceiptPush, lambda m: m.lease_id == start.lease_id, count=2)
    await host.stop()  # the phone keeps the session; the store keeps the lease
    assert phones[0].agent.open_lease_id == start.lease_id
    host = await start_host(tmp_path, net, gateway, phones)
    try:
        hello = gateway.received.hellos[-1]
        assert [lease.lease_id for lease in hello.open_leases] == [start.lease_id]
        (ended,) = await gateway.wait_for(LeaseEnded)
        assert ended.reason is EndReason.HOST_ERROR
        assert ended.end_receipt is not None and ended.end_receipt.body.kind is ReceiptKind.END
        assert phones[0].agent.open_lease_id is None
        await outbox_empty(host)
    finally:
        await host.stop()


async def test_restart_resumes_an_adoptable_session(tmp_path: Path, net: Net, gateway: FakeGateway) -> None:
    agent = SimAgent(SimPhoneSpec(index=0, seed=3, action_latency_ms=5), SIM_CA, state_dir=tmp_path / "p0")
    phone = SimPhone(agent)  # SimPhone.resume_session adopts the session the agent still runs
    host = await start_host(tmp_path, net, gateway, [phone])
    start = await gateway.start_lease(first_pub(host))
    await gateway.wait_for(ReceiptPush, lambda m: m.lease_id == start.lease_id, count=2)
    await host.stop()
    seen = max(seqs_of(gateway, start.lease_id))
    host = await start_host(tmp_path, net, gateway, [phone])
    try:
        assert [v.lease_id for v in host.sessions.views()] == [start.lease_id]
        await gateway.wait_for(ReceiptPush, lambda m: m.lease_id == start.lease_id and m.receipt.body.seq > seen + 1)
        await gateway.send(ActionCommand(req_id="after-restart", lease_id=start.lease_id, timeout_ms=5_000,
                                         action=TapAction(x=5, y=5)))
        (done,) = await gateway.wait_for(ActionDone)
        assert done.result.ok
        await gateway.send(LeaseStop(lease_id=start.lease_id, reason=EndReason.RELEASED))
        (ended,) = await gateway.wait_for(LeaseEnded)
        assert ended.end_receipt is not None
        seqs = sorted(set(seqs_of(gateway, start.lease_id)))
        assert seqs == list(range(1, ended.last_seq))
    finally:
        await host.stop()


async def test_restart_after_reboot_reports_device_lost(tmp_path: Path, net: Net, gateway: FakeGateway) -> None:
    phones = sim_phones(tmp_path / "phones", 1)
    host = await start_host(tmp_path, net, gateway, phones)
    start = await gateway.start_lease(first_pub(host))
    await gateway.wait_for(ReceiptPush, lambda m: m.lease_id == start.lease_id)
    await host.stop()
    phones[0].agent.reboot()
    host = await start_host(tmp_path, net, gateway, phones)
    try:
        (ended,) = await gateway.wait_for(LeaseEnded)
        assert ended.reason is EndReason.DEVICE_LOST and ended.end_receipt is None and ended.last_seq >= 1
    finally:
        await host.stop()
