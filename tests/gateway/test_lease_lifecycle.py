"""Leases across gateway restarts, host reconnects, failed endings and clock steps: a phone is never rented twice,
an ending always finishes with its first stop time, expiries reach the host, and leaves neither overlap nor land in
a closed ledger period."""

from __future__ import annotations

import asyncio
import contextlib
import sqlite3
import time
from typing import Any

import pytest

from spare.gateway.hub import HOST_FAULTS
from spare.gateway.registry import DeviceFilter
from spare.ledger.receipts import find_overlaps
from spare.protocol.hub import LeaseEnded, LeaseExpiry, LeaseStop
from spare.protocol.leases import EndReason
from spare.protocol.ledger import AvailableEntry, PeriodFile
from spare.protocol.receipts import ReceiptKind
from spare.protocol.renter import LeaseClosed

from .env import Env, EnvFactory, phone, until

# Endings wait up to 3 s for the host's END receipt, so a test can act while one is in progress.
SLOW_ENDINGS = {"lease_reconnect_grace_s": 6.0, "end_receipt_timeout_s": 3.0, "ledger_grace_s": 3.0,
                "ledger_period_s": 10.0, "commit_deadline_s": 4.0}


async def closed_lease(client: Any, lease_id: str) -> LeaseClosed | None:
    body = (await client.get(f"/v1/leases/{lease_id}")).json()
    return LeaseClosed.model_validate(body) if "leaf" in body else None


async def rent(client: Any, **request: Any) -> dict[str, Any]:
    response = await client.post("/v1/leases", json={"max_minutes": 1, **request})
    assert response.status_code == 200, response.text
    return dict(response.json())


async def release(client: Any, lease_id: str) -> LeaseClosed:
    response = await client.delete(f"/v1/leases/{lease_id}")
    assert response.status_code == 200, response.text
    return LeaseClosed.model_validate(response.json())


def ending(env: Env, lease_id: str) -> bool:
    live = env.gw.leases._live.get(lease_id)  # noqa: SLF001
    return live is not None and live.closing is not None


# ---------------------------------------------------------------------------------------------- one phone, one lease


@pytest.mark.parametrize("how", ["released", "expired"])
async def test_a_phone_is_not_rented_again_while_its_lease_ends_after_a_restart(make_env: EnvFactory,
                                                                               how: str) -> None:
    """PB-1: after a restart, lease A is ending (released by its renter, or expired during the outage) and waits for
    an END receipt when its host comes back without it. The phone is announced available again, yet it stays
    reserved until A is finalized, and the next lease starts after A's leaf ends."""
    env = await make_env(settings_kwargs={"timing": SLOW_ENDINGS})
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    device = host.device_pubs[0]
    key, client = await env.renter()
    a = (await rent(client, device_pub=device, max_minutes=2))["lease_id"]
    await asyncio.sleep(0.6)
    if how == "expired":
        async with env.gw.db.transaction() as tx:
            await tx.update_lease(a, expires_ms=env.gw.clock() + 300)
    await env.stop_gateway()
    await host.drop()
    await host._end_session(a, EndReason.HOST_ERROR, notify=False)  # noqa: SLF001 - the session ended meanwhile
    await asyncio.sleep(0.4)
    await env.start_gateway()
    renter = env.client(key)
    released = asyncio.create_task(renter.delete(f"/v1/leases/{a}")) if how == "released" else None
    await until(lambda: ending(env, a))
    async with env.gw.leases.ledger_lock:  # A cannot be finalized meanwhile
        await host.connect()  # Hello without A; the phone is announced available
        await env.admitted(1)
        assert env.gw.registry.get(device).lease_id == a  # type: ignore[union-attr]
        for request in ({"device_pub": device}, {"model": "pixel-8a"}):
            busy = await renter.post("/v1/leases", json={"max_minutes": 1, **request})
            assert busy.status_code == 409 and busy.json()["error"] == "no_device_available"
    if released is not None:
        old = LeaseClosed.model_validate((await released).json())
    else:
        old = await until(lambda: closed_lease(renter, a), within=8)
    assert old.lease.end_reason is not None and old.lease.end_reason.value == how
    new = await release(renter, (await rent(renter, device_pub=device))["lease_id"])
    assert old.leaf is not None and new.leaf is not None and new.leaf.start_ms >= old.leaf.end_ms
    assert find_overlaps([old.leaf, new.leaf]) == []


async def test_a_phone_stays_reserved_until_its_dropped_lease_is_finalized(make_env: EnvFactory) -> None:
    """ECO-8: the host comes back after a restart without lease A. A's ending (gateway_shutdown: the host gave it up
    while the gateway was away) queues behind other endings (the ledger lock); meanwhile the phone cannot be rented,
    so no lease can start before A's end."""
    env = await make_env(settings_kwargs={"timing": {"lease_reconnect_grace_s": 6.0}})
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    device = host.device_pubs[0]
    key, client = await env.renter()
    a = (await rent(client, device_pub=device, max_minutes=2))["lease_id"]
    await asyncio.sleep(0.6)
    await env.restart_gateway()
    await until(lambda: not host.connected)
    await host._end_session(a, EndReason.HOST_ERROR, notify=False)  # noqa: SLF001
    gw = env.gw
    _key, other = await env.renter()
    async with gw.leases.ledger_lock:  # other endings are verifying their receipts
        await host.connect()
        await until(lambda: ending(env, a))
        await env.admitted(1)
        busy = await other.post("/v1/leases", json={"device_pub": device, "max_minutes": 1})
        assert busy.status_code == 409
    old: LeaseClosed = await until(lambda: closed_lease(env.client(key), a), within=5)
    assert old.lease.end_reason is not None and old.lease.end_reason.value == "gateway_shutdown"
    new = await release(other, (await rent(other, device_pub=device))["lease_id"])
    assert old.leaf is not None and new.leaf is not None and find_overlaps([old.leaf, new.leaf]) == []


async def test_allocation_skips_a_phone_whose_lease_is_unfinished(env: Env) -> None:
    """The invariant holds even when the registry has lost its mark on the phone."""
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    device = host.device_pubs[0]
    _key, client = await env.renter()
    a = (await rent(client))["lease_id"]
    env.gw.registry.mark_free(device, a, env.gw.clock())
    assert [d.device_pub for d in env.gw.registry.rentable(DeviceFilter())] == [device]  # the registry thinks so
    for request in ({"device_pub": device}, {"model": "pixel-8a"}, {}):
        busy = await client.post("/v1/leases", json={"max_minutes": 1, **request})
        assert busy.status_code == 409, request
    await release(client, a)


async def test_a_host_back_during_an_ending_gets_its_lease_stop_again(make_env: EnvFactory) -> None:
    """A lease is released while its host is reconnecting (LeaseStop is lost). The host comes back still running
    the session: the lease is kept in Welcome, LeaseStop is sent again, and the END receipt closes the lease at the
    time of the release."""
    env = await make_env(settings_kwargs={"timing": SLOW_ENDINGS})
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    a = (await rent(client, max_minutes=2))["lease_id"]
    await asyncio.sleep(0.8)
    await host.drop()
    await until(lambda: env.gw.leases._live[a].lost_since_ms is not None)  # noqa: SLF001
    released_at = env.gw.clock()
    released = asyncio.create_task(client.delete(f"/v1/leases/{a}"))
    await until(lambda: ending(env, a))
    began = time.monotonic()
    welcome = await host.connect()
    assert welcome.open_leases == [a]
    closed = LeaseClosed.model_validate((await released).json())
    assert time.monotonic() - began < SLOW_ENDINGS["end_receipt_timeout_s"]  # ended by the END receipt
    assert any(isinstance(m, LeaseStop) and m.lease_id == a for m in host.received)
    assert closed.lease.end_reason is not None and closed.lease.end_reason.value == "released"
    assert closed.receipts[-1].body.kind is ReceiptKind.END and host.sessions == {}
    assert closed.leaf is not None and closed.lease.started_ms is not None
    assert closed.leaf.billed_ms <= released_at + 50 - closed.lease.started_ms  # metered to the release


async def test_an_ending_cut_short_by_a_restart_is_finished_after_it(make_env: EnvFactory) -> None:
    """PB-6: the gateway stops while a release waits for the END receipt. After the restart the lease is not active
    again: it ends RELEASED at the first release, and the time since is not billed."""
    timing = {"end_receipt_timeout_s": 8.0, "ledger_grace_s": 8.0, "commit_deadline_s": 9.0,
              "ledger_period_s": 30.0, "lease_reconnect_grace_s": 15.0}
    env = await make_env(settings_kwargs={"timing": timing})
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    key, client = await env.renter()
    a = (await rent(client, max_minutes=2))["lease_id"]
    await asyncio.sleep(1.0)
    await host.drop()
    await until(lambda: env.gw.leases._live[a].lost_since_ms is not None)  # noqa: SLF001
    released = asyncio.create_task(client.delete(f"/v1/leases/{a}"))
    await until(lambda: ending(env, a))
    stop_ms = env.gw.leases._live[a].rec.stop_ms  # noqa: SLF001
    await env.stop_gateway()  # the ending is cut short (uvicorn and the lease service give up waiting)
    with contextlib.suppress(Exception):
        await released
    await env.start_gateway()
    welcome = await host.connect()
    assert welcome.open_leases == [a]  # kept only to receive LeaseStop and send the END receipt
    renter = env.client(key)
    closed: LeaseClosed = await until(lambda: closed_lease(renter, a), within=8)
    assert closed.lease.end_reason is not None and closed.lease.end_reason.value == "released"
    async with env.gw.db.read() as tx:
        rec = await tx.lease(a)
    assert rec is not None and (rec.stop_ms, rec.stop_reason) == (stop_ms, "released")
    assert stop_ms is not None and closed.lease.started_ms is not None and closed.leaf is not None
    assert closed.leaf.billed_ms <= stop_ms - closed.lease.started_ms


async def test_a_lost_lease_expiry_is_sent_again_after_a_reconnect(env: Env) -> None:
    """PB-9: the LeaseExpiry of an extension dies with the host's socket; after the reconnect the host gets the new
    expiry again, so it does not hard-stop the lease at the old one. An early EXPIRED from a host is a host fault, and
    the lease ends host_error (J.3)."""
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    a = (await rent(client))["lease_id"]
    expires_ms = (await client.get(f"/v1/leases/{a}")).json()["expires_ms"]
    await until(lambda: a in host.sessions and host.sessions[a].expires_ms == expires_ms)
    gw = env.gw
    sent = gw.hub.send_to

    async def lossy(miner_hotkey: str, message: Any) -> bool:
        return False if isinstance(message, LeaseExpiry) else await sent(miner_hotkey, message)

    gw.hub.send_to = lossy  # type: ignore[method-assign]
    extended = (await client.post(f"/v1/leases/{a}/extend", json={"minutes": 5})).json()
    gw.hub.send_to = sent  # type: ignore[method-assign]
    assert host.sessions[a].expires_ms < extended["expires_ms"]
    await host.drop()
    await host.connect()
    await until(lambda: host.sessions[a].expires_ms == extended["expires_ms"])
    faults = HOST_FAULTS.value(reason="early_expiry")
    await host.send(LeaseEnded(lease_id=a, reason=EndReason.EXPIRED, last_seq=host.sessions[a].last_seq))
    closed: LeaseClosed = await until(lambda: closed_lease(client, a))
    assert closed.lease.end_reason is not None and closed.lease.end_reason.value == "host_error"
    assert HOST_FAULTS.value(reason="early_expiry") == faults + 1


async def phone_entry(env: Env, client: Any, period: int, device_pub: str) -> AvailableEntry | None:
    """The phone's entry in ``period``'s available set, once the period is closed."""
    period_ms = env.gw.ledger.period_ms
    await until(lambda: env.gw.ledger.min_open_ms() > period * period_ms, within=6)
    entries = map(AvailableEntry.parse, (await client.get(f"/v1/ledger/periods/{period}/available")).json())
    return next((e for e in entries if e.device_pub == device_pub), None)


@pytest.mark.parametrize("reason", [EndReason.RELEASED, EndReason.GATEWAY_SHUTDOWN, EndReason.EXPIRED])
async def test_a_failing_host_cannot_end_its_lease_as_a_success(env: Env, reason: EndReason) -> None:
    """protocol NEW-1, INC-ECO-4 (J.3): the phone stops signing and its host ends the lease itself, before the
    receipt watchdog would, as released, gateway_shutdown or an expiry minutes early. The renter sees host_error, the
    host fault is counted and the phone's entry counts the failure."""
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    lid = (await rent(client))["lease_id"]
    await asyncio.sleep(0.8)
    host.faults.stop_ticks = True
    fault = "early_expiry" if reason is EndReason.EXPIRED else "bad_end_reason"
    before = HOST_FAULTS.value(reason=fault)
    await host.send(LeaseEnded(lease_id=lid, reason=reason, last_seq=host.sessions[lid].last_seq))
    closed: LeaseClosed = await until(lambda: closed_lease(client, lid))
    assert closed.lease.end_reason is EndReason.HOST_ERROR and HOST_FAULTS.value(reason=fault) == before + 1
    assert closed.lease.ended_ms is not None
    entry = await phone_entry(env, client, closed.lease.ended_ms // env.gw.ledger.period_ms, host.device_pubs[0])
    assert entry is not None and (entry.leases, entry.failures) == (1, 1)


@pytest.mark.parametrize("close_code", [1000, 1012])
async def test_a_host_socket_dropped_during_provisioning_fails_the_lease(env: Env, monkeypatch: pytest.MonkeyPatch,
                                                                         close_code: int) -> None:
    """J.4 control: while the gateway runs, a host socket that closes during provisioning fails the lease as the
    phone's failure, also when the host closes it with 1012 itself: a close code never passes for a gateway
    shutdown."""
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    starting = host.phones[0]
    start_session = starting.start_session

    async def slow(*args: Any) -> Any:
        await asyncio.sleep(30)
        return await start_session(*args)

    monkeypatch.setattr(starting, "start_session", slow)
    _key, client = await env.renter()
    creating = asyncio.create_task(client.post("/v1/leases", json={"max_minutes": 1}))
    await until(lambda: bool(env.gw.leases._live))  # noqa: SLF001 - allocated, the phone is starting the session
    await host._ws.close(code=close_code)  # noqa: SLF001
    failed = (await creating).json()
    assert (failed["status"], failed["end_reason"]) == ("failed", "provisioning_failed")
    entry = await phone_entry(env, client, failed["ended_ms"] // env.gw.ledger.period_ms, host.device_pubs[0])
    assert entry is not None and (entry.leases, entry.failures) == (1, 1)


@pytest.mark.parametrize("renter_retries", [True, False])
async def test_a_failed_ending_is_retried(env: Env, renter_retries: bool) -> None:
    """ROB-7: one database error while ending a lease used to wedge the lease, the phone and the reservation until
    a restart. The ending is retried: by the renter's next DELETE, or by the timers after a short backoff."""
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    a = (await rent(client))["lease_id"]
    await asyncio.sleep(0.6)
    billing = env.gw.billing
    settle = billing.settle
    calls: list[str] = []

    async def flaky(tx: Any, lease_id: str, cost: int) -> None:
        calls.append(lease_id)
        if len(calls) == 1:
            raise sqlite3.OperationalError("database is locked")
        await settle(tx, lease_id, cost)

    billing.settle = flaky  # type: ignore[method-assign]
    assert (await client.delete(f"/v1/leases/{a}")).status_code == 500
    if renter_retries:
        closed = await release(client, a)
    else:
        closed = await until(lambda: closed_lease(client, a), within=5)
    assert closed.lease.end_reason is not None and closed.lease.end_reason.value == "released"
    assert closed.leaf is not None and len(calls) == 2
    assert (await client.get("/v1/balance")).json()["reserved_uusd"] == 0
    assert env.gw.registry.get(host.device_pubs[0]).lease_id is None  # type: ignore[union-attr]
    _other_key, other = await env.renter()
    await release(other, (await rent(other))["lease_id"])


# ---------------------------------------------------------------------------------------------- clock steps


class SteppedClock:
    """The gateway's wall clock with an adjustable offset (an NTP step)."""

    def __init__(self) -> None:
        self.offset_ms = 0

    def __call__(self) -> int:
        return time.time_ns() // 1_000_000 + self.offset_ms


async def test_leaves_stay_in_open_periods_and_apart_when_the_clock_steps_back(make_env: EnvFactory) -> None:
    """PB-10: after the clock steps back into a closed period, an ending lease's leaf goes to the oldest open period
    (and is published there); and after a smaller step back the phone's next lease still starts where the previous
    one's leaf ended (receipts tolerate a step below the clock skew tolerance)."""
    clock = SteppedClock()
    env = await make_env(app_kwargs={"clock": clock})
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    device = host.device_pubs[0]
    _key, client = await env.renter()
    a = (await rent(client))["lease_id"]
    gw = env.gw
    period_ms = gw.ledger.period_ms
    p = gw.clock() // period_ms
    await until(lambda: gw.ledger.min_open_ms() > p * period_ms, within=6)  # period p is closed
    clock.offset_ms -= gw.clock() - (p * period_ms + period_ms // 2)  # back into the middle of p
    old = await release(client, a)
    assert old.leaf is not None and old.leaf.period > p
    clock.offset_ms = 0
    await until(lambda: gw.ledger.min_open_ms() > old.leaf.period * period_ms, within=6)  # type: ignore[union-attr]
    published = PeriodFile.model_validate((await client.get(f"/v1/ledger/periods/{old.leaf.period}")).json())
    assert old.leaf in published.leaves

    first = await release(client, (await rent(client, device_pub=device))["lease_id"])
    clock.offset_ms -= 300  # the clock steps back right after the lease ended
    second = await release(client, (await rent(client, device_pub=device))["lease_id"])
    assert first.leaf is not None and second.leaf is not None
    assert second.leaf.start_ms >= first.leaf.end_ms and find_overlaps([first.leaf, second.leaf]) == []
