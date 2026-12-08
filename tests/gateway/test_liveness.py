"""The gateway's own liveness proofs (INC-ECO-2): a phone is admitted, and earns admitted time, only while it signs the
gateway's nonces; a phone announced again proves itself again; hosts budget the gateway like any requester."""

from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace

from spare.gateway.liveness import Liveness
from spare.protocol.hub import NONCES_PER_PROBE_INTERVAL, DeviceGone, DeviceUpdate, SignNonce

from .env import Env, phone, until


def _nonces(host: object, device_pub: str) -> list[SignNonce]:
    return [m for m in host.received if isinstance(m, SignNonce) and m.device_pub == device_pub]  # type: ignore[attr-defined]


async def test_a_phone_that_stops_signing_loses_admission_within_the_window(env: Env) -> None:
    """The host keeps announcing the phone available, but the phone no longer signs: before, it stayed admitted and
    kept earning admitted time on the host's word alone."""
    host = await env.add_host(0, [phone(0), phone(1, "Pixel 9")])
    await env.admitted(2)
    pub, other = host.device_pubs
    registry = env.gw.registry
    nonces = _nonces(host, pub)
    assert nonces and {n.validator_hotkey for n in nonces} == {env.gw.keys.gateway_key}
    timing = env.settings.timing
    window_s = 2 * timing.liveness_interval_s + timing.clock_skew_tolerance_ms / 1000
    host.faults.refuse_nonces = True  # the phone answers, but signs nothing
    await until(lambda: not registry.get(pub).admitted, within=window_s + 1)  # type: ignore[union-attr]
    assert "no_liveness" in registry.get(pub).reasons  # type: ignore[union-attr]
    assert registry.available_set() == []  # the ledger's ticks credit admitted time to this set only
    assert host.connected and registry.get(pub).conn_id is not None  # type: ignore[union-attr]
    host.faults.refuse_nonces = False
    await env.admitted(2)
    assert other in registry.available_set()


async def test_a_phone_announced_again_is_admitted_only_after_a_new_proof(env: Env) -> None:
    """The dodge: DeviceGone when a probe arrives for a phone that cannot sign, then the phone announced again a moment
    later, admitted at once because its verdict was kept."""
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    pub = host.device_pubs[0]
    registry = env.gw.registry
    announcement = await host.announcement(host.phones[0])
    host.faults.refuse_nonces = True
    await host.send(DeviceGone(device_pub=pub))
    await until(lambda: not registry.get(pub).admitted)  # type: ignore[union-attr]
    asked = len(_nonces(host, pub))
    await host.send(DeviceUpdate(device=announcement))
    await until(lambda: registry.get(pub).conn_id is not None)  # type: ignore[union-attr]
    admitted = []
    for _ in range(30):  # three liveness intervals: the proof from before DeviceGone no longer counts
        device = registry.get(pub)
        assert device is not None
        admitted.append(device.admitted)
        await asyncio.sleep(env.settings.timing.liveness_interval_s / 10)
    assert not any(admitted) and device.reasons == ("no_liveness",)
    assert len(_nonces(host, pub)) > asked  # it was asked at once
    host.faults.refuse_nonces = False
    await env.admitted(1)


async def test_the_gateway_asks_each_phone_twice_per_probe_interval(env: Env) -> None:
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    pub = host.device_pubs[0]
    intervals = 4
    before = len(_nonces(host, pub))
    await asyncio.sleep(intervals * env.settings.timing.probe_interval_s)
    asked = len(_nonces(host, pub)) - before
    assert intervals <= asked <= 2 * intervals + 1 <= NONCES_PER_PROBE_INTERVAL * intervals  # within the budget


async def test_a_leased_phone_stays_admitted_through_its_receipts(env: Env) -> None:
    """R.6: the gateway wires LeaseService's on_alive to Registry.mark_alive, so a lease's LeaseReady and accepted
    receipts prove its phone alive. A leased phone that signs none of the gateway's own nonces stays admitted (and
    earns admitted time) for as long as its receipts come; released, it leaves admission within the window."""
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    pub = host.device_pubs[0]
    registry = env.gw.registry
    _key, client = await env.renter()
    lease = (await client.post("/v1/leases", json={"max_minutes": 2})).json()
    assert env.gw.leases.is_active(lease["lease_id"])
    host.faults.refuse_nonces = True  # from now on only the lease's receipts can prove the phone alive
    timing = env.settings.timing
    window_s = 2 * timing.liveness_interval_s + timing.clock_skew_tolerance_ms / 1000
    deadline = time.monotonic() + 3 * window_s
    while time.monotonic() < deadline:
        device = registry.get(pub)
        assert device is not None and device.admitted, device.reasons if device else None
        await asyncio.sleep(timing.liveness_interval_s / 10)
    assert pub in registry.available_set()
    assert (await client.delete(f"/v1/leases/{lease['lease_id']}")).status_code == 200
    await until(lambda: not registry.get(pub).admitted, within=window_s + 1)  # type: ignore[union-attr]
    assert registry.get(pub).reasons == ("no_liveness",)  # type: ignore[union-attr]



def test_an_ask_without_proof_is_repeated_after_half_an_interval() -> None:
    """A single unanswered nonce used to leave the next ask a whole interval away, at the very edge of the admission
    window (2 intervals plus the clock tolerance): one lost answer could withdraw an honest phone for a moment."""

    class _Hub:
        def welcomed(self, miner_hotkey: str) -> bool:
            return True

    now = 1_000_000
    liveness = Liveness(None, _Hub(), lambda: now, requester="gw", interval_s=10, wait_s=60)  # type: ignore[arg-type]
    assert liveness._wait_s == 5  # an answer may take half an interval at most, so the second try is never blocked
    device = SimpleNamespace(device_pub="aa", miner_hotkey="m", conn_id=7, alive_ms=now - 10_000)
    assert liveness._due(device, now)  # type: ignore[arg-type]
    liveness._asked["aa"] = (7, now)  # asked now; no proof comes back
    assert not liveness._due(device, now + 4_999)  # type: ignore[arg-type]
    assert liveness._due(device, now + 5_000)  # type: ignore[arg-type]
    device.alive_ms = now + 100  # this time the phone signed
    assert not liveness._due(device, now + 5_000)  # type: ignore[arg-type]
    assert not liveness._due(device, now + 10_099)  # type: ignore[arg-type]
    assert liveness._due(device, now + 10_100)  # type: ignore[arg-type]
