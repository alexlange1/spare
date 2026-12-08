"""Renter REST API end to end: accounts, top-ups, offers, leases, every action, extension, release."""

from __future__ import annotations

import asyncio
import hashlib
import time
from collections.abc import AsyncIterator
from typing import Any

import httpx

from spare.config import Economics
from spare.gateway.api import MAX_WEBHOOK_BYTES
from spare.gateway.app import MAX_BODY_BYTES
from spare.ledger.leaves import Candidate, candidates_root
from spare.ledger.receipts import verify_receipts
from spare.protocol.leases import ActionType
from spare.protocol.ledger import LeafKind, Rail
from spare.protocol.renter import ErrorCode, LeaseClosed

from .env import Env, EnvFactory, phone, standard_hosts, until


def error(response: Any) -> ErrorCode:
    return ErrorCode(response.json()["error"])


async def test_accounts_balance_and_topups(env: Env) -> None:
    anon = env.client()
    assert error(await anon.get("/v1/balance")) is ErrorCode.UNAUTHORIZED
    bad = env.client("spk_" + "0" * 40)
    assert (await bad.get("/v1/balance")).status_code == 401
    created = (await anon.post("/v1/accounts")).json()
    assert created["account_id"].startswith("acct_") and created["api_key"].startswith("spk_")
    client = env.client(created["api_key"])
    assert (await client.get("/v1/balance")).json() == {"balance_uusd": 0, "reserved_uusd": 0, "available_uusd": 0,
                                                       "daily_spend_cap_uusd": 200_000_000}
    topup = (await client.post("/v1/topups", json={"rail": "fake", "amount_uusd": 5_000_000})).json()
    assert topup["status"] == "credited" and topup["credited_uusd"] == 5_000_000
    assert (await client.get(f"/v1/topups/{topup['topup_id']}")).json()["status"] == "credited"
    assert (await client.get("/v1/balance")).json()["balance_uusd"] == 5_000_000
    too_big = await client.post("/v1/topups", json={"rail": "fake", "amount_uusd": 100_000_001})
    assert error(too_big) is ErrorCode.INVALID_REQUEST
    card = await client.post("/v1/topups", json={"rail": "card", "amount_uusd": 1_000_000})
    assert card.status_code == 400 and error(card) is ErrorCode.RAIL_DISABLED
    gamma = await client.post("/v1/topups", json={"rail": "gamma", "amount_uusd": 1_000_000})
    assert error(gamma) is ErrorCode.INVALID_REQUEST and "link a hotkey" in gamma.json()["message"]
    # Only the stored hash of the key exists in the database.
    async with env.gw.db.read() as tx:
        stored = [row[0] for row in await tx.all("SELECT key_hash FROM api_keys")]
    assert created["api_key"] not in stored
    assert hashlib.sha256(env.gw.pepper + created["api_key"].encode()).hexdigest() in stored


async def test_offers_rent_every_action_extend_and_release(env: Env) -> None:
    a, b = await standard_hosts(env)
    _key, client = await env.renter()
    offers = (await client.get("/v1/devices")).json()
    assert len(offers) == 3 and {o["status"] for o in offers} == {"available"}
    assert [o["model_slug"] for o in (await client.get("/v1/devices", params={"model": "pixel-9"})).json()] == [
        "pixel-9"]
    assert {o["country"] for o in (await client.get("/v1/devices", params={"country": "US"})).json()} == {"US"}
    assert (await client.get("/v1/devices", params={"android_min": 17})).json() == []

    # Rent by filter: the only Pixel 8a in the US is host B's phone.
    by_filter = (await client.post("/v1/leases", json={"model": "pixel-8a", "country": "US", "max_minutes": 2})).json()
    assert by_filter["device_pub"] == b.device_pubs[0] and by_filter["status"] == "active"
    # Rent by device_pub: host A's Pixel 9.
    target = a.device_pubs[1]
    lease = (await client.post("/v1/leases", json={"device_pub": target, "max_minutes": 3})).json()
    assert lease["device_pub"] == target and lease["model"] == "Pixel 9" and lease["reserved_uusd"] == 90_000
    lid = lease["lease_id"]
    assert (await client.get("/v1/devices", params={"model": "pixel-9"})).json()[0]["status"] == "leased"

    async def act(body: dict[str, Any]) -> dict[str, Any]:
        response = await client.post(f"/v1/leases/{lid}/actions", json=body)
        assert response.status_code == 200, response.text
        result = response.json()
        assert result["ok"], result
        return result

    shot = await act({"action": "screenshot", "max_size": 512})
    assert shot["screenshot"]["screen_width"] == 1080 and max(shot["screenshot"]["width"],
                                                               shot["screenshot"]["height"]) <= 512
    elements = (await act({"action": "list_elements"}))["elements"]
    assert elements
    assert (await act({"action": "tap", "ref": elements[0]["ref"]}))["tapped"] is not None
    await act({"action": "tap", "x": 540, "y": 1200})
    await act({"action": "long_press", "x": 540, "y": 1200})
    await act({"action": "double_tap", "x": 540, "y": 1200})
    await act({"action": "swipe", "direction": "up"})
    await act({"action": "swipe", "x1": 500, "y1": 1500, "x2": 500, "y2": 600})
    await act({"action": "press_button", "button": "HOME"})
    await act({"action": "open_url", "url": "https://example.com/hello"})
    await act({"action": "type_text", "text": "hello", "submit": True})
    apps = (await act({"action": "list_apps"}))["apps"]
    package = next(app["package"] for app in apps if "browser" in app["package"])
    await act({"action": "launch_app", "package": package})
    await act({"action": "stop_app", "package": package})
    installed = await act({"action": "install_apk", "url": "https://example.com/files/demo-app.apk"})
    assert installed["action"] == ActionType.INSTALL_APK.value
    jpeg = await client.get(f"/v1/leases/{lid}/screenshot")
    assert jpeg.headers["content-type"] == "image/jpeg" and jpeg.content[:2] == b"\xff\xd8"
    invalid = await client.post(f"/v1/leases/{lid}/actions", json={"action": "tap", "x": 1})
    assert error(invalid) is ErrorCode.INVALID_REQUEST

    extended = (await client.post(f"/v1/leases/{lid}/extend", json={"minutes": 2})).json()
    assert extended["expires_ms"] == lease["expires_ms"] + 120_000
    assert extended["reserved_uusd"] == 150_000
    assert (await client.get("/v1/balance")).json()["reserved_uusd"] == 150_000 + by_filter["reserved_uusd"]
    assert a.sessions[lid].expires_ms == extended["expires_ms"]

    await asyncio.sleep(1.3)
    closed = LeaseClosed.model_validate((await client.delete(f"/v1/leases/{lid}")).json())
    assert closed.lease.status.value == "ended" and closed.lease.end_reason.value == "released"
    leaf = closed.leaf
    assert leaf is not None and leaf.kind is LeafKind.LEASE and leaf.rail is Rail.FAKE
    assert leaf.lease_id == lid and leaf.device_pub == target and leaf.miner_hotkey == a.hotkey
    assert leaf.gateway_nonce == lease["gateway_nonce"] and leaf.alloc.value == "device"
    assert leaf.receipt_count == len(closed.receipts) >= 3
    assert closed.receipts[-1].body.kind.value == "end"
    spki = env.gw.registry.get(target).identity_spki_der
    assert verify_receipts(closed.receipts, spki, leaf, 500, 500).ok
    metered = closed.lease.ended_ms - closed.lease.started_ms
    assert leaf.billed_ms == min(leaf.billed_ms, closed.receipts[-1].body.served_ms)
    assert 1_000 <= leaf.billed_ms <= metered
    assert leaf.amount_uusd == leaf.billed_ms * 30_000 // 60_000 == closed.lease.cost_uusd
    assert leaf.start_ms == lease["created_ms"] and leaf.end_ms == closed.lease.ended_ms
    again = (await client.get(f"/v1/leases/{lid}")).json()
    assert LeaseClosed.model_validate(again) == closed
    assert error(await client.post(f"/v1/leases/{lid}/actions", json={"action": "list_apps"})) \
        is ErrorCode.LEASE_NOT_ACTIVE
    assert lid not in a.sessions
    balance = (await client.get("/v1/balance")).json()
    assert balance["balance_uusd"] == 10_000_000 - leaf.amount_uusd
    assert balance["reserved_uusd"] == by_filter["reserved_uusd"]
    # Released phones are rentable again, idle since the end of the lease.
    assert env.gw.registry.get(target).idle_since_ms == closed.lease.ended_ms
    assert (await client.delete(f"/v1/leases/{by_filter['lease_id']}")).json()["lease"]["status"] == "ended"


async def test_allocation_rule_and_candidates(env: Env) -> None:
    a, b = await standard_hosts(env)
    _key, client = await env.renter()
    pool = [env.gw.registry.get(pub) for pub in (a.device_pubs[0], b.device_pubs[0])]
    idle = {d.device_pub: d.idle_since_ms for d in pool}
    lease = (await client.post("/v1/leases", json={"model": "pixel-8a", "max_minutes": 1})).json()
    lid = lease["lease_id"]
    expected = min(pool, key=lambda d: (d.idle_since_ms, hashlib.sha256((lid + d.device_pub).encode()).digest()))
    assert lease["device_pub"] == expected.device_pub
    closed = (await client.delete(f"/v1/leases/{lid}")).json()
    leaf = closed["leaf"]
    assert leaf["alloc"] == "filter" and leaf["filter_model"] == "pixel-8a" and leaf["candidate_count"] == 2
    assert leaf["candidates_root"] == candidates_root(Candidate(p, i) for p, i in idle.items())
    # A lease that ended right away bills nothing but still has a leaf with the START receipt.
    assert closed["lease"]["started_ms"] is not None and len(closed["receipts"]) >= 1


async def test_refusals_and_demand_events(make_env: EnvFactory) -> None:
    env = await make_env(settings_kwargs={"economics": Economics(max_concurrent_leases=1,
                                                                 daily_spend_cap_uusd=500_000)})
    a = await env.add_host(0, [phone(0), phone(1)])
    await env.admitted(2)
    _key, client = await env.renter()
    missing = await client.post("/v1/leases", json={"model": "pixel-10"})
    assert missing.status_code == 409 and error(missing) is ErrorCode.NO_DEVICE_AVAILABLE
    _poor_key, poor = await env.renter(topup_uusd=0)
    assert error(await poor.post("/v1/leases", json={"model": "pixel-8a"})) is ErrorCode.INSUFFICIENT_FUNDS
    assert error(await poor.post("/v1/leases", json={"model": "pixel-10"})) is ErrorCode.NO_DEVICE_AVAILABLE
    over_cap = await client.post("/v1/leases", json={"model": "pixel-8a", "max_minutes": 20})
    assert over_cap.status_code == 429
    first = (await client.post("/v1/leases", json={"max_minutes": 1})).json()
    second = await client.post("/v1/leases", json={"max_minutes": 1})
    assert error(second) is ErrorCode.RATE_LIMITED and "at most 1" in second.json()["message"]
    _other_key, other = await env.renter()
    assert error(await other.get(f"/v1/leases/{first['lease_id']}")) is ErrorCode.LEASE_NOT_FOUND
    assert error(await other.delete(f"/v1/leases/{first['lease_id']}")) is ErrorCode.LEASE_NOT_FOUND
    assert (await client.get("/v1/leases/ls_" + "0" * 24)).status_code == 404
    async with env.gw.db.read() as tx:
        rows = [tuple(r) for r in await tx.all("SELECT demand_class, kind FROM demand_events")]
    # One unmet (funded renter, pixel-10) and one served; the broke renter's request does not count.
    assert sorted(rows) == [("pixel-10", "unmet"), ("pixel-8a", "served")]
    await client.delete(f"/v1/leases/{first['lease_id']}")
    assert a.sessions == {}


async def test_provisioning_failure_expiry_and_timeouts(make_env: EnvFactory) -> None:
    env = await make_env(settings_kwargs={"timing": {"action_timeout_s": 1.0}})
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    host.faults.refuse_sessions = True
    refused = await client.post("/v1/leases", json={"max_minutes": 1})
    # The lease exists and failed (a validator's hidden job must be able to count this against the phone).
    assert refused.status_code == 200, refused.text
    failed = refused.json()
    assert failed["status"] == "failed" and failed["end_reason"] == "provisioning_failed"
    assert failed["cost_uusd"] == 0 and failed["billed_ms"] == 0
    state = (await client.get(f"/v1/leases/{failed['lease_id']}")).json()
    assert state["lease"]["status"] == "failed" and state["leaf"] is None
    assert (await client.get("/v1/balance")).json()["reserved_uusd"] == 0
    host.faults.refuse_sessions = False
    lease = (await client.post("/v1/leases", json={"max_minutes": 1})).json()
    host.faults.ignore_actions = True
    slow = await client.post(f"/v1/leases/{lease['lease_id']}/actions", json={"action": "list_apps"})
    assert slow.status_code == 504 and error(slow) is ErrorCode.ACTION_TIMEOUT
    host.faults.ignore_actions = False
    live = env.gw.leases._live[lease["lease_id"]]  # noqa: SLF001 - shorten the lease to test expiry
    live.rec.expires_ms = env.gw.clock() + 300
    closed = await until(lambda: _closed(client, lease["lease_id"]), within=5)
    assert closed["lease"]["end_reason"] == "expired"
    assert closed["leaf"]["billed_ms"] <= closed["lease"]["expires_ms"] - closed["lease"]["started_ms"]
    assert lease["lease_id"] not in host.sessions


async def _closed(client: Any, lease_id: str) -> dict[str, Any] | None:
    body = (await client.get(f"/v1/leases/{lease_id}")).json()
    return body if "leaf" in body else None


async def test_large_bodies_are_refused_before_they_are_read(env: Env) -> None:
    """SEC-2: bodies are capped before they are read in full, parsed or authenticated (413, not 401 or 422); the
    Stripe webhook has its own, larger cap; ordinary requests are unaffected."""
    anon = env.client()
    big = b'{"max_minutes": 1, "pad": "' + b"x" * (MAX_BODY_BYTES + 1) + b'"}'
    response = await anon.post("/v1/leases", content=big, headers={"content-type": "application/json"})
    assert response.status_code == 413
    streamed = await anon.post("/v1/leases", content=_chunks(big), headers={"content-type": "application/json"})
    assert error(streamed) is ErrorCode.INVALID_REQUEST  # no Content-Length: cut off while it streams in
    assert streamed.json()["message"] == "Content Too Large"
    webhook = b"x" * (MAX_WEBHOOK_BYTES + 1)
    assert (await anon.post("/v1/stripe/webhook", content=webhook)).status_code == 413
    assert (await anon.post("/v1/stripe/webhook", content=b"x" * (MAX_BODY_BYTES + 1))).status_code != 413
    for path in ("/mcp", "/v1/relay/nonce", "/v1/rails/gamma/link"):  # the MCP mount and every router: one cap
        assert (await anon.post(path, content=big, headers={"content-type": "application/json"})).status_code == 413
    _key, client = await env.renter()
    assert (await client.get("/v1/balance")).status_code == 200


async def test_signups_are_limited_per_ipv6_64_and_in_total(env: Env) -> None:
    """SEC-10: the addresses of one IPv6 /64 share one sign-up bucket (20 at once, then one per 2 s), and all
    sign-ups together get 100 at once, then 5 per second."""
    assert env.app is not None
    app = env.app

    async def signup(host: str) -> int:
        transport = httpx.ASGITransport(app=app, client=(host, 40_000))
        async with httpx.AsyncClient(transport=transport, base_url=env.url) as client:
            return (await client.post("/v1/accounts")).status_code

    started = time.monotonic()
    assert [await signup(f"2001:db8:0:1::{n + 1:x}") for n in range(20)] == [200] * 20
    assert await signup("2001:db8:0:1:ffff:ffff:ffff:ffff") == 429  # another address of the same /64
    assert await signup("2001:db8:0:2::1") == 200  # another /64
    codes = await asyncio.gather(*(signup(f"2001:db8:1:{n:x}::1") for n in range(120)))
    accepted = 21 + codes.count(200)
    assert codes.count(429) == 120 - codes.count(200) > 0
    assert accepted <= 100 + 5 * (time.monotonic() - started) + 1


async def _chunks(data: bytes) -> AsyncIterator[bytes]:
    for start in range(0, len(data), 16 * 1024):
        yield data[start:start + 16 * 1024]
