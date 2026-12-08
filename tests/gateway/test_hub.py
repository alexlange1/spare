"""The miner hub: admission, reconnects within and beyond the grace, receipt checks and protocol violations."""

from __future__ import annotations

import asyncio
import json
import secrets
import socket
import time
from typing import Any

import pytest
import websockets

from spare.gateway import hub as hub_module
from spare.gateway import stream as stream_module
from spare.gateway.hub import HOST_FAULTS, HostGone
from spare.gateway.leases import RECEIPTS_REJECTED, RECEIPTS_STALLED
from spare.net.btauth import websocket_headers
from spare.protocol.common import new_nonce_hex
from spare.protocol.devices import DeviceStatus
from spare.protocol.hub import (
    MAX_HOST_MESSAGE_BYTES,
    Ack,
    BundlePush,
    DeviceUpdate,
    Hello,
    LeaseEnded,
    LeaseExpiry,
    LeaseStop,
    Ping,
    ReceiptPush,
    Welcome,
)
from spare.protocol.leases import EndReason
from spare.protocol.receipts import ReceiptKind
from spare.protocol.renter import LeaseClosed

from .env import Env, EnvFactory, phone, until
from .host import _GATEWAY_MESSAGE, TestHost


async def closed_lease(client: Any, lease_id: str) -> LeaseClosed | None:
    body = (await client.get(f"/v1/leases/{lease_id}")).json()
    return LeaseClosed.model_validate(body) if "leaf" in body else None


async def close_code(ws: Any) -> int:
    with pytest.raises(websockets.ConnectionClosed) as info:
        for _ in range(20):
            await asyncio.wait_for(ws.recv(), 5)
    return info.value.rcvd.code if info.value.rcvd is not None else -1


async def test_reconnect_within_grace_keeps_the_lease(env: Env) -> None:
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    lease = (await client.post("/v1/leases", json={"max_minutes": 2})).json()
    lid = lease["lease_id"]
    await asyncio.sleep(0.6)
    await host.drop()
    await asyncio.sleep(0.6)  # ticks are buffered on the host meanwhile
    busy = await client.post(f"/v1/leases/{lid}/actions", json={"action": "list_apps"})
    assert busy.status_code == 409 and "reconnecting" in busy.json()["message"]
    assert host.outbox
    welcome = await host.connect()
    assert welcome.open_leases == [lid]
    await until(lambda: not host.outbox and env.gw.leases.is_active(lid) and
                env.gw.leases._live[lid].lost_since_ms is None)  # noqa: SLF001
    ok = await client.post(f"/v1/leases/{lid}/actions", json={"action": "list_apps"})
    assert ok.status_code == 200 and ok.json()["ok"]
    await asyncio.sleep(0.3)
    closed = LeaseClosed.model_validate((await client.delete(f"/v1/leases/{lid}")).json())
    assert closed.lease.end_reason.value == "released"
    seqs = [r.body.seq for r in closed.receipts]
    assert seqs == list(range(len(seqs))) and len(seqs) >= 4  # the buffered ticks were replayed and accepted
    assert closed.receipts[-1].body.kind is ReceiptKind.END


async def test_an_action_pending_when_the_host_drops_is_still_a_reconnecting_host(env: Env) -> None:
    """VAL3-1: the hub now fails requests a dropped socket leaves open with ``HostDropped`` (the relay's failed
    probe). For a lease it stays what it was: the host is reconnecting, and the lease waits out the grace."""
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"max_minutes": 2})).json()["lease_id"]
    host.faults.ignore_actions = True
    conn = env.gw.hub.connection(host.hotkey)
    assert conn is not None
    pending = asyncio.create_task(client.post(f"/v1/leases/{lid}/actions", json={"action": "list_apps"}))
    await until(lambda: bool(conn.pending))
    await host.drop()
    busy = await asyncio.wait_for(pending, 5)
    assert busy.status_code == 409 and "reconnecting" in busy.json()["message"]
    assert env.gw.leases.is_active(lid)
    host.faults.ignore_actions = False
    await host.connect()
    await until(lambda: env.gw.leases._live[lid].lost_since_ms is None)  # noqa: SLF001
    assert (await client.post(f"/v1/leases/{lid}/actions", json={"action": "list_apps"})).status_code == 200


async def test_host_away_beyond_grace_ends_device_lost(env: Env) -> None:
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"max_minutes": 2})).json()["lease_id"]
    await asyncio.sleep(0.8)
    await host.drop()
    closed: LeaseClosed = await until(lambda: closed_lease(client, lid), within=5)
    assert closed.lease.end_reason.value == "device_lost"
    assert closed.leaf is not None and closed.leaf.receipt_count >= 2
    assert closed.leaf.billed_ms <= closed.receipts[-1].body.served_ms
    assert (await client.get("/v1/balance")).json()["reserved_uusd"] == 0
    welcome = await host.connect()
    assert welcome.open_leases == [] and host.sessions == {}  # the host ended its session too
    await env.admitted(1)


async def test_hello_without_the_lease_ends_it(env: Env) -> None:
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"max_minutes": 2})).json()["lease_id"]
    await host.drop()
    session = host.sessions.pop(lid)  # the host "restarted" and forgot the session
    session.ticker.cancel()
    await session.phone.end_session(lid)
    host.outbox.clear()
    await host.connect()
    closed: LeaseClosed = await until(lambda: closed_lease(client, lid), within=3)
    assert closed.lease.end_reason.value == "device_lost"


async def test_tampered_receipts_are_refused_and_not_billed(env: Env) -> None:
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    before = RECEIPTS_REJECTED.value(reason="receipt_sig")
    host.faults.tamper_receipts = True
    lid = (await client.post("/v1/leases", json={"max_minutes": 2})).json()["lease_id"]
    await asyncio.sleep(1.2)
    closed = LeaseClosed.model_validate((await client.delete(f"/v1/leases/{lid}")).json())
    assert closed.leaf is not None and closed.leaf.receipt_count == 1  # only START verified
    assert closed.leaf.billed_ms == 0 and closed.lease.cost_uusd == 0
    assert RECEIPTS_REJECTED.value(reason="receipt_sig") > before
    # A duplicate of an accepted receipt is ignored (dedupe on lease_id, seq), not a violation.
    await host.send(ReceiptPush(lease_id=lid, receipt=closed.receipts[0]))
    await asyncio.sleep(0.1)
    assert host.connected


async def test_admission_rules(env: Env) -> None:
    host = await env.add_host(0, [phone(0), phone(1, serial="SPARECLONE0001")])
    await env.admitted(2)
    registry = env.gw.registry
    pub = host.device_pubs[0]
    # The announced spec must name the attested device.
    announcement = await host.announcement(host.phones[0])
    lying = announcement.model_copy(update={"spec": announcement.spec.model_copy(update={"model": "Pixel 9"})})
    await host.send(DeviceUpdate(device=lying))
    await until(lambda: not registry.get(pub).admitted)
    assert any(r.startswith("model_mismatch") for r in registry.get(pub).reasons)
    await host.send(DeviceUpdate(device=announcement))
    await until(lambda: registry.get(pub).admitted)
    # A phone the host marks unavailable is not rentable.
    await host.send(DeviceUpdate(device=announcement.model_copy(update={"status": DeviceStatus.MAINTENANCE})))
    await until(lambda: not registry.get(pub).admitted)
    await host.send(DeviceUpdate(device=announcement))
    await until(lambda: registry.get(pub).admitted)
    # A clone (same serial, same model) under another miner is a duplicate device_id: only the first counts.
    clone = await env.add_host(1, [phone(9, serial="SPARECLONE0001")])
    await until(lambda: registry.get(clone.device_pubs[0]) is not None
                and registry.get(clone.device_pubs[0]).best_verdict(registry.attest_period) is not None)
    assert not registry.get(clone.device_pubs[0]).admitted
    assert "duplicate" in registry.get(clone.device_pubs[0]).reasons
    assert registry.get(host.device_pubs[1]).admitted


async def test_hub_violations_close_the_socket(env: Env) -> None:
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    other = TestHost(ws_url=env.hub_url, miner=env.miners[1], owner_hotkey=env.owner.hotkey_ss58, phones=[],
                     chain=env.chain, attest_period_blocks=host.attest_period_blocks, receipt_interval_s=0.5)
    # Unsigned upgrade and an unregistered signer are refused before the socket opens.
    with pytest.raises(websockets.InvalidStatus) as unsigned:
        await websockets.connect(env.hub_url)
    assert unsigned.value.response.status_code == 403
    stranger = TestHost(ws_url=env.hub_url, miner=env.stranger, owner_hotkey=env.owner.hotkey_ss58, phones=[],
                        chain=env.chain, attest_period_blocks=1, receipt_interval_s=0.5)
    with pytest.raises(websockets.InvalidStatus) as unregistered:
        await stranger.open_socket()
    assert unregistered.value.response.status_code == 403
    # Hello naming another hotkey.
    ws = await other.open_socket()
    await ws.send(Hello(miner_hotkey=env.miners[2].hotkey_ss58, host_version="x", boot_ms=0).model_dump_json())
    assert await close_code(ws) == 1008
    # Announcing a phone that is live on another socket is ignored (a host fault), never a reason to close.
    ws = await other.open_socket()
    await ws.send(Hello(miner_hotkey=other.hotkey, host_version="x", boot_ms=0,
                        devices=[await host.announcement(host.phones[0])]).model_dump_json())
    assert isinstance(_GATEWAY_MESSAGE.validate_json(await asyncio.wait_for(ws.recv(), 5)), Welcome)
    device = env.gw.registry.get(host.device_pubs[0])
    assert device is not None and device.miner_hotkey == host.hotkey and device.admitted
    await ws.close()
    # Garbage and messages about another miner's lease.
    ws = await other.open_socket()
    await ws.send(Hello(miner_hotkey=other.hotkey, host_version="x", boot_ms=0).model_dump_json())
    await ws.recv()  # Welcome
    await ws.send('{"type": "nonsense"}')
    assert await close_code(ws) == 1008
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"max_minutes": 1})).json()["lease_id"]
    await asyncio.sleep(0.6)
    ws = await other.open_socket()
    await ws.send(Hello(miner_hotkey=other.hotkey, host_version="x", boot_ms=0).model_dump_json())
    await ws.recv()
    stolen = (await client.get(f"/v1/leases/{lid}")).json()
    assert stolen["status"] == "active"
    start_receipt = env.gw.leases._live[lid].receipts[0]  # noqa: SLF001 - a real receipt of miner 0's lease
    await ws.send(ReceiptPush(lease_id=lid, receipt=start_receipt).model_dump_json())
    assert await close_code(ws) == 1008
    assert env.gw.leases.is_active(lid) and host.connected  # the real host is unaffected
    await client.delete(f"/v1/leases/{lid}")


def acks(host: TestHost) -> list[int]:
    return [i for m in host.received if isinstance(m, Ack) for i in m.outbox_ids]


async def test_outbox_messages_are_acknowledged_after_they_are_stored(env: Env) -> None:
    """PB-8, ROB-9: Ack is the host's only licence to forget an outbox row, so it follows the database commit; a
    duplicate is acknowledged too (else the host would resend it forever), and a LeaseEnded is acknowledged only
    after the lease's stop and reason are persisted (a restart then still ends it with the host's reason)."""
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"max_minutes": 2})).json()["lease_id"]
    await until(lambda: len(env.gw.leases._live[lid].receipts) >= 2)  # noqa: SLF001
    accepted = env.gw.leases._live[lid].receipts[1]  # noqa: SLF001
    await host.send(ReceiptPush(lease_id=lid, receipt=accepted, outbox_id=7))  # a replayed duplicate
    await until(lambda: 7 in acks(host))
    original = env.gw.leases.on_receipt

    async def crash(conn: Any, message: ReceiptPush) -> None:
        raise RuntimeError("the database is gone")

    env.gw.leases.on_receipt = crash  # type: ignore[method-assign]
    await host.send(ReceiptPush(lease_id=lid, receipt=accepted, outbox_id=8))
    await until(lambda: not host.connected)  # the socket died with the handler ...
    assert 8 not in acks(host)  # ... and nothing was acknowledged
    env.gw.leases.on_receipt = original  # type: ignore[method-assign]
    await host.connect()
    session = host.sessions.pop(lid)
    assert session.ticker is not None
    session.ticker.cancel()
    end = env.gw.leases.end

    async def late_end(live: Any, reason: EndReason, *, stop_ms: int | None = None) -> LeaseClosed:
        await asyncio.sleep(1.0)  # the ending runs late (a busy gateway, or one about to die)
        return await end(live, reason, stop_ms=stop_ms)

    env.gw.leases.end = late_end  # type: ignore[method-assign]
    await host.send(LeaseEnded(lease_id=lid, reason=EndReason.HOST_ERROR, last_seq=session.last_seq, outbox_id=9))
    await until(lambda: 9 in acks(host))
    async with env.gw.db.read() as tx:
        rec = await tx.lease(lid)
    assert rec is not None and rec.stop_reason == EndReason.HOST_ERROR.value
    closed = await until(lambda: closed_lease(client, lid), within=5)
    assert closed.lease.end_reason is EndReason.HOST_ERROR
    await session.phone.end_session(lid)


async def test_a_lease_the_gateway_no_longer_has_is_stopped_on_the_host(env: Env) -> None:
    """PB-3: a host reporting a lease that failed or ended (a session started after provisioning had timed out) is
    told to stop it, once."""
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"max_minutes": 1})).json()["lease_id"]
    await until(lambda: len(env.gw.leases._live[lid].receipts) >= 2)  # noqa: SLF001
    receipt = env.gw.leases._live[lid].receipts[1]  # noqa: SLF001
    await client.delete(f"/v1/leases/{lid}")
    for _ in range(2):
        await host.send(ReceiptPush(lease_id=lid, receipt=receipt))
    await until(lambda: any(isinstance(m, LeaseStop) and m.lease_id == lid and m.reason is EndReason.RELEASED
                            for m in host.received[-5:]))
    await asyncio.sleep(0.3)
    stops = [m for m in host.received if isinstance(m, LeaseStop) and m.lease_id == lid]
    assert len(stops) == 2  # the release itself, then one for the stray receipts (not one per receipt)


async def test_a_lease_whose_receipts_stop_ends_host_error(env: Env) -> None:
    """PB-2: the phone stops signing while its host stays connected: the gateway warns, then ends the lease
    HOST_ERROR, billed to the last valid receipt, instead of serving unbilled time until the expiry."""
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    ended = RECEIPTS_STALLED.value(action="ended")
    host.faults.stop_ticks = True
    lid = (await client.post("/v1/leases", json={"max_minutes": 2})).json()["lease_id"]
    closed: LeaseClosed = await until(lambda: closed_lease(client, lid), within=8)
    assert closed.lease.end_reason is EndReason.HOST_ERROR and closed.lease.cost_uusd == 0
    assert RECEIPTS_STALLED.value(action="ended") == ended + 1 and RECEIPTS_STALLED.value(action="warned") >= 1


async def test_host_fault_metrics_have_a_fixed_set_of_labels(env: Env) -> None:
    """NEW-2: a registered miner reconnecting with junk cannot mint metric series (memory and /metrics size)."""
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    before = len(HOST_FAULTS.samples())
    bad = HOST_FAULTS.value(reason="bad_message")
    for _ in range(20):
        ws = await host.open_socket()
        await ws.send(json.dumps({"type": secrets.token_hex(6)}))
        assert await close_code(ws) == 1008
    assert len(HOST_FAULTS.samples()) <= before + 1
    assert HOST_FAULTS.value(reason="bad_message") == bad + 20


# ---------------------------------------------------------------------------------------------- round 3


def pings(host: TestHost) -> int:
    return sum(1 for m in host.received if isinstance(m, Ping))


async def test_nothing_reaches_a_host_before_its_welcome(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    """PROT2-3: the hub published a new socket, then verified its Hello's chains before Welcome; a Ping, LeaseStop or
    LeaseExpiry sent meanwhile reached the host first and broke its handshake."""
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    await host.drop()
    announce = env.gw.registry.announce

    async def slow(*args: Any, **kwargs: Any) -> Any:
        await asyncio.sleep(0.5)  # a cold identity cache after a gateway restart
        return await announce(*args, **kwargs)

    monkeypatch.setattr(env.gw.registry, "announce", slow)
    ws = await host.open_socket()
    await ws.send((await host.hello()).model_dump_json())
    await until(lambda: env.gw.hub.connection(host.hotkey) is not None)
    lid = "ls_" + "0" * 24
    sends = asyncio.gather(env.gw.hub.send_to(host.hotkey, Ping(t_ms=1)),
                           env.gw.hub.send_to(host.hotkey, LeaseStop(lease_id=lid, reason=EndReason.RELEASED)),
                           env.gw.hub.send_to(host.hotkey, LeaseExpiry(lease_id=lid, expires_ms=1)))
    assert isinstance(_GATEWAY_MESSAGE.validate_json(await asyncio.wait_for(ws.recv(), 5)), Welcome)
    assert await sends == [True, True, True]
    seen: set[type] = set()
    while not {Ping, LeaseStop, LeaseExpiry} <= seen:
        seen.add(type(_GATEWAY_MESSAGE.validate_json(await asyncio.wait_for(ws.recv(), 5))))
    await ws.close()


async def test_a_host_that_stops_reading_is_dropped_and_holds_nothing_up(env: Env,
                                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    """security NEW-1: a host that kept its TCP window shut wedged every send to it forever: it was never detached,
    its phones stayed admitted, relayed nonces hung past their timeout, the shared ping loop stalled and the gateway
    could not shut down."""
    monkeypatch.setattr(hub_module, "HOST_SEND_TIMEOUT_S", 1.0)
    attacker = await env.add_host(0, [phone(0)])
    honest = await env.add_host(1, [phone(1)])
    await env.admitted(2)
    pub = attacker.device_pubs[0]
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"device_pub": pub, "max_minutes": 1})).json()["lease_id"]
    receipt = env.gw.leases._live[lid].receipts[0]  # noqa: SLF001 - a real receipt of the attacker's own lease
    await client.delete(f"/v1/leases/{lid}")
    await attacker.drop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    sock.connect(("127.0.0.1", env.port))
    headers = websocket_headers(attacker.miner, env.hub_url, receiver_ss58=env.owner.hotkey_ss58)
    raw = await websockets.connect(env.hub_url, sock=sock, additional_headers=headers, compression=None, max_queue=1,
                                   ping_interval=None)
    await raw.send((await attacker.hello()).model_dump_json())
    assert isinstance(_GATEWAY_MESSAGE.validate_json(await asyncio.wait_for(raw.recv(), 5)), Welcome)
    conn = env.gw.hub.connection(attacker.hotkey)
    assert conn is not None
    started = time.monotonic()
    for i in range(100_000):  # every replayed receipt of its ended lease is acknowledged; the Acks are never read
        try:
            await asyncio.wait_for(raw.send(ReceiptPush(lease_id=lid, receipt=receipt, outbox_id=i + 1)
                                            .model_dump_json()), 1.0)
        except (TimeoutError, websockets.ConnectionClosed):
            break
    timing = env.settings.timing
    await until(lambda: conn.detached, within=1.0 + 3 * timing.hub_ping_s + 2)
    assert time.monotonic() - started < 30
    device = env.gw.registry.get(pub)
    assert env.gw.hub.connection(attacker.hotkey) is None and (device is None or not device.admitted)
    with pytest.raises(HostGone):
        await asyncio.wait_for(env.gw.hub.request_nonce(pub, new_nonce_hex(), env.validator.hotkey_ss58, 0.5), 1.5)
    before = pings(honest)
    await asyncio.sleep(2.5 * timing.hub_ping_s)
    assert pings(honest) > before and honest.connected
    started = time.monotonic()
    await env.stop_gateway()
    assert time.monotonic() - started < 5
    raw.transport.abort()


async def test_a_host_that_answers_no_pings_is_dropped(make_env: EnvFactory) -> None:
    env = await make_env(settings_kwargs={"timing": {"hub_ping_s": 0.3}})
    honest = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    silent = TestHost(ws_url=env.hub_url, miner=env.miners[1], owner_hotkey=env.owner.hotkey_ss58, phones=[],
                      chain=env.chain, attest_period_blocks=honest.attest_period_blocks, receipt_interval_s=0.5)
    faults = HOST_FAULTS.value(reason="no_pong")
    ws = await silent.open_socket()
    await ws.send(Hello(miner_hotkey=silent.hotkey, host_version="silent", boot_ms=0).model_dump_json())
    await until(lambda: env.gw.hub.connection(silent.hotkey) is not None)
    await until(lambda: env.gw.hub.connection(silent.hotkey) is None, within=3)
    assert HOST_FAULTS.value(reason="no_pong") == faults + 1
    assert honest.connected and env.gw.hub.connection(honest.hotkey) is not None
    with pytest.raises(websockets.ConnectionClosed):
        for _ in range(100):
            await asyncio.wait_for(ws.recv(), 5)


async def test_a_busy_host_that_answers_its_pings_is_not_dropped(make_env: EnvFactory,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    """The gateway saw a Pong only when the socket's read loop got to it: while earlier messages were slow to handle
    (bundle checks behind a slow chain read), a host that answered every ping was dropped as no_pong."""
    env = await make_env(settings_kwargs={"timing": {"hub_ping_s": 0.3}})
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    add_bundle = env.gw.registry.add_bundle

    async def slow(*args: Any, **kwargs: Any) -> Any:
        await asyncio.sleep(0.4)
        return await add_bundle(*args, **kwargs)

    monkeypatch.setattr(env.gw.registry, "add_bundle", slow)
    bundle = await host.bundle(host.phones[0])
    faults = HOST_FAULTS.value(reason="no_pong")
    conn = env.gw.hub.connection(host.hotkey)
    assert conn is not None
    for _ in range(12):  # 4.8 s of work queued on the read loop, far past three ping intervals
        await host.send(BundlePush(bundle=bundle))
    await asyncio.sleep(5.5)
    assert HOST_FAULTS.value(reason="no_pong") == faults
    assert host.connected and env.gw.hub.connection(host.hotkey) is conn and not conn.detached


async def test_no_websocket_compression_is_negotiated(env: Env) -> None:
    """INC-SEC-2: with permessage-deflate, 8 KiB on the wire inflated to 8 MiB before any check."""
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    ws = await host.open_socket()  # the websockets client offers permessage-deflate
    assert "Sec-WebSocket-Extensions" not in ws.response.headers
    await ws.close()
    stream = await websockets.connect(f"ws://127.0.0.1:{env.port}/v1/leases/ls_{'0' * 24}/stream")
    assert "Sec-WebSocket-Extensions" not in stream.response.headers
    await stream.close()


async def test_an_oversized_hub_message_is_refused_before_it_is_parsed(env: Env,
                                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    parsed: list[int] = []
    parse = hub_module._parse

    def counting(text: str) -> Any:
        parsed.append(len(text))
        return parse(text)

    monkeypatch.setattr(hub_module, "_parse", counting)
    faults = HOST_FAULTS.value(reason="message_too_large")
    await host.send_raw("x" * (MAX_HOST_MESSAGE_BYTES + 1))
    await until(lambda: not host.connected)
    assert HOST_FAULTS.value(reason="message_too_large") == faults + 1 and parsed == []


async def test_the_live_stream_reads_only_a_small_text_ticket(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    """INC-SEC-2: the anonymous live-stream socket ran json.loads on its first message, whatever its size."""
    await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"max_minutes": 1})).json()["lease_id"]
    parsed: list[str] = []
    ticket_of = stream_module._ticket_of
    monkeypatch.setattr(stream_module, "_ticket_of", lambda text: parsed.append(text) or ticket_of(text))
    url = f"ws://127.0.0.1:{env.port}/v1/leases/{lid}/stream"

    async def first(message: str | bytes) -> int:
        ws = await websockets.connect(url, max_size=None)
        await ws.send(message)
        return await close_code(ws)

    assert await first("x" * 1_000_000) == 1009 and await first(b"\x00" * 64) == 1009 and parsed == []
    ticket = (await client.post(f"/v1/leases/{lid}/view-ticket")).json()["ticket"]
    assert await first(json.dumps({"ticket": ticket.upper()})) == 1008  # read strictly: 64 lower-case hex
    ticket = (await client.post(f"/v1/leases/{lid}/view-ticket")).json()["ticket"]
    ws = await websockets.connect(url)
    await ws.send(json.dumps({"ticket": ticket}))
    assert isinstance(await asyncio.wait_for(ws.recv(), 5), bytes)  # frames flow
    await ws.send("a viewer only listens")
    assert await close_code(ws) == 1008
