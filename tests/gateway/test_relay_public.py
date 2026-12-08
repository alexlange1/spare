"""Validator relay (btauth + permit), public stats, the trust statement, ops routes and the live screen."""

from __future__ import annotations

import asyncio
import json
import secrets
import time
from typing import Any

import httpx
import pytest
import websockets

from spare.attestation.bundle import verify_nonce_signature
from spare.chain.keys import KeyBundle, dev_bundle
from spare.config import GatewayConfig
from spare.crypto import sr25519
from spare.gateway.stream import MAX_TICKETS_PER_LEASE, TICKET_TTL_MS, StreamHub, stream_origins
from spare.net.btauth import BtAuth
from spare.protocol.attest import AttestationBundle, NonceResponse
from spare.protocol.common import RAO_PER_TAO, b64d
from spare.protocol.hub import NONCES_PER_PROBE_INTERVAL
from spare.protocol.status import NetworkStats
from spare.protocol.trust import TrustInfo, parse_trust_message

from .env import DEV, Env, EnvFactory, phone, standard_hosts, until


def signed(env: Env, who: KeyBundle) -> httpx.AsyncClient:
    client = httpx.AsyncClient(base_url=env.url, auth=BtAuth(who, env.owner.hotkey_ss58), timeout=10)
    env.clients.append(client)
    return client


async def test_relay_needs_btauth_and_a_permit(make_env: EnvFactory) -> None:
    listed = dev_bundle("//Spare/MinerCold/2", "//Spare/Miner/2", DEV)  # env.miners[2]
    env = await make_env(settings_kwargs={"validator_hotkeys": [listed.hotkey_ss58]})
    a, b = await standard_hosts(env)
    unsigned = await env.client().get("/v1/relay/bundles")
    assert unsigned.status_code == 401 and unsigned.json()["error"] == "unauthorized"
    assert (await signed(env, env.miners[0]).get("/v1/relay/bundles")).status_code == 403  # no permit
    assert (await signed(env, env.stranger).get("/v1/relay/bundles")).status_code == 403  # not registered
    assert (await signed(env, env.miners[2]).get("/v1/relay/bundles")).status_code == 200  # allow-listed
    validator = signed(env, env.validator)
    assert (await validator.get("/v1/relay/bundles")).status_code == 403
    await env.chain.add_stake(env.netuid, env.validator, 10 * RAO_PER_TAO)
    await until(lambda: _status(validator, "/v1/relay/bundles", 200), within=8)
    bundles = [AttestationBundle.model_validate(x) for x in (await validator.get("/v1/relay/bundles")).json()]
    assert {x.device_pub for x in bundles} == set(a.device_pubs + b.device_pubs)

    device_pub = a.device_pubs[0]
    nonce = secrets.token_hex(32)
    body = {"device_pub": device_pub, "nonce": nonce, "validator_hotkey": env.validator.hotkey_ss58}
    answer = NonceResponse.model_validate((await validator.post("/v1/relay/nonce", json=body)).json())
    spki = env.gw.registry.get(device_pub).identity_spki_der
    assert verify_nonce_signature(spki, nonce, env.validator.hotkey_ss58, device_pub, b64d(answer.signature))
    other = await validator.post("/v1/relay/nonce", json={**body, "validator_hotkey": env.miners[0].hotkey_ss58})
    assert other.status_code == 403
    missing = await validator.post("/v1/relay/nonce", json={**body, "device_pub": "ab" * 32})
    assert missing.status_code == 410 and missing.json()["error"] == "device_lost"


async def _status(client: httpx.AsyncClient, path: str, status: int) -> bool:
    return (await client.get(path)).status_code == status


async def test_relay_tells_a_refusing_phone_from_a_lost_host(env: Env) -> None:
    a, _b = await standard_hosts(env)
    await env.chain.add_stake(env.netuid, env.validator, 10 * RAO_PER_TAO)
    validator = signed(env, env.validator)
    await until(lambda: _status(validator, "/v1/relay/bundles", 200), within=8)
    body = {"device_pub": a.device_pubs[0], "validator_hotkey": env.validator.hotkey_ss58}

    a.faults.refuse_nonces = True  # the host is connected, the phone answers without a signature
    refused = await validator.post("/v1/relay/nonce", json={**body, "nonce": secrets.token_hex(32)})
    assert refused.status_code == 502 and refused.json()["error"] == "device_refused"
    assert "refused by test" in refused.json()["message"]

    a.faults.refuse_nonces = False
    signed_ok = await validator.post("/v1/relay/nonce", json={**body, "nonce": secrets.token_hex(32)})
    assert signed_ok.status_code == 200

    await a.drop()  # the host is gone from the hub: only now is the phone lost
    await until(lambda: env.gw.hub.connection(a.hotkey) is None)
    lost = await validator.post("/v1/relay/nonce", json={**body, "nonce": secrets.token_hex(32)})
    assert lost.status_code == 410 and lost.json()["error"] == "device_lost"


async def _pending_relayed_nonce(env: Env, host: Any, pub: str) -> asyncio.Task[httpx.Response]:
    """Relay a validator nonce the phone never answers; returns once the host has the ``SignNonce``."""
    await env.chain.add_stake(env.netuid, env.validator, 10 * RAO_PER_TAO)
    validator = signed(env, env.validator)
    await until(lambda: _status(validator, "/v1/relay/bundles", 200), within=8)
    sim = host.phone(pub)
    original = sim.sign_nonce
    asked = asyncio.Event()

    async def silent_for_validators(nonce: str, requester: str) -> Any:
        if requester == env.validator.hotkey_ss58:  # the gateway's own liveness nonces are still signed
            asked.set()
            await asyncio.Event().wait()
        return await original(nonce, requester)

    sim.sign_nonce = silent_for_validators
    body = {"device_pub": pub, "validator_hotkey": env.validator.hotkey_ss58, "nonce": secrets.token_hex(32)}
    pending = asyncio.create_task(validator.post("/v1/relay/nonce", json=body))
    await asyncio.wait_for(asked.wait(), 5)
    return pending


async def test_dropping_the_hub_socket_on_a_pending_relayed_nonce_is_a_failed_probe(env: Env) -> None:
    """VAL3-1: a host whose phone cannot answer a relayed nonce dropped its hub socket and was answered
    ``device_lost``, which validators count as unreachable (UNKNOWN, never counted). It had the nonce: the answer is
    ``action_timeout``, a failed probe, as if it had stayed connected and silent."""
    a, _b = await standard_hosts(env)
    pending = await _pending_relayed_nonce(env, a, a.device_pubs[0])
    await a.drop()
    answer = await asyncio.wait_for(pending, 10)
    assert answer.status_code == 504 and answer.json()["error"] == "action_timeout"


async def test_a_replaced_hub_socket_fails_its_pending_relayed_nonce_too(env: Env) -> None:
    a, _b = await standard_hosts(env)
    pending = await _pending_relayed_nonce(env, a, a.device_pubs[0])
    old = env.gw.hub.connection(a.hotkey)
    assert old is not None
    await a.connect()  # a second socket of the same hotkey replaces the first
    await until(lambda: old.detached)
    answer = await asyncio.wait_for(pending, 10)
    assert answer.status_code == 504 and answer.json()["error"] == "action_timeout"


async def test_a_gateway_shutdown_leaves_a_pending_relayed_nonce_device_lost(env: Env) -> None:
    """The gateway closing the socket itself is not the host's doing: the probe stays unreachable."""
    a, _b = await standard_hosts(env)
    pending = await _pending_relayed_nonce(env, a, a.device_pubs[0])
    env.gw.leases.begin_shutdown()
    await env.gw.hub.close_all()
    answer = await asyncio.wait_for(pending, 10)
    assert answer.status_code == 410 and answer.json()["error"] == "device_lost"


async def test_stats_trust_and_ops(env: Env) -> None:
    await standard_hosts(env)
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"model": "pixel-9", "max_minutes": 1})).json()["lease_id"]
    stats = NetworkStats.model_validate((await env.client().get("/v1/network/stats")).json())
    assert stats.phones_online == 3 and stats.phones_leased == 1 and stats.miners_online == 2
    assert stats.countries == {"DE": 2, "US": 1} and stats.models == {"pixel-8a": 2, "pixel-9": 1}
    assert stats.leases_24h == 1 and stats.price_uusd_per_min == 30_000 and stats.netuid == env.netuid
    assert len(stats.minutes_by_day) == 7
    await client.delete(f"/v1/leases/{lid}")

    trust = (await env.client().get("/v1/trust")).json()
    keys = env.gw.keys
    assert TrustInfo.model_validate(trust).owner_hotkey == keys.owner_hotkey == env.owner.hotkey_ss58
    assert parse_trust_message(trust["message"]) == (keys.gateway_key, keys.buyback_coldkey, 1)
    assert trust["owner_coldkey"] == env.owner.coldkey_ss58
    assert sr25519.verify(env.owner.coldkey_ss58, trust["message"].encode(), trust["signature"])
    metagraph = await env.chain.metagraph(env.netuid)
    assert metagraph.owner_coldkey == trust["owner_coldkey"]

    ops = env.client()
    assert (await ops.get("/healthz")).status_code == 200
    ready = (await ops.get("/readyz")).json()
    assert ready["ready"] and ready["checks"] == {"chain": True, "ledger": True, "hub": True, "status_list": True}
    metrics = (await ops.get("/metrics")).text
    assert "spare_gateway_leases_ended_total" in metrics and "spare_gateway_hosts_connected" in metrics
    assert env.app is not None
    remote = httpx.AsyncClient(transport=httpx.ASGITransport(app=env.app, client=("203.0.113.9", 4000)),
                               base_url=env.url)
    env.clients.append(remote)
    assert (await remote.get("/metrics")).status_code == 403  # G.1: loopback only without a metrics token
    assert (await remote.get("/v1/network/stats")).status_code == 200


async def test_metrics_need_the_configured_token(make_env: EnvFactory) -> None:
    """G.1: with ``GatewayConfig.metrics_token`` (SPARE_GATEWAY__METRICS_TOKEN) every client, loopback too, must
    send it."""
    env = await make_env(settings_kwargs={"gateway_extra": {"metrics_token": "gateway-metrics-token"}})
    ops = env.client()
    assert (await ops.get("/metrics")).status_code == 401
    metrics = await ops.get("/metrics", headers={"Authorization": "Bearer gateway-metrics-token"})
    assert metrics.status_code == 200 and "spare_gateway_hosts_connected" in metrics.text


async def test_live_screen_stream(env: Env) -> None:
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"max_minutes": 1})).json()["lease_id"]
    ws_url = f"ws://127.0.0.1:{env.port}/v1/leases/{lid}/stream"

    ticket = (await client.post(f"/v1/leases/{lid}/view-ticket")).json()["ticket"]
    async with websockets.connect(ws_url, origin=env.url) as ws:
        await ws.send(json.dumps({"ticket": ticket}))
        frame = await asyncio.wait_for(ws.recv(), 5)
        assert isinstance(frame, bytes) and frame[:2] == b"\xff\xd8"
        assert env.gw.streams.viewers(lid) == 1
        await client.delete(f"/v1/leases/{lid}")
        event = None
        while not isinstance(event, str):
            event = await asyncio.wait_for(ws.recv(), 5)
        assert json.loads(event) == {"event": "ended", "reason": "released"}
    assert host.sessions == {}

    lid2 = (await client.post("/v1/leases", json={"max_minutes": 1})).json()["lease_id"]
    url2 = f"ws://127.0.0.1:{env.port}/v1/leases/{lid2}/stream"
    reused = (await client.post(f"/v1/leases/{lid2}/view-ticket")).json()["ticket"]
    async with websockets.connect(url2) as ws:  # no Origin header: a non-browser client
        await ws.send(json.dumps({"ticket": reused}))
        assert isinstance(await asyncio.wait_for(ws.recv(), 5), bytes)
    async with websockets.connect(url2) as ws:  # tickets are single use
        await ws.send(json.dumps({"ticket": reused}))
        with pytest.raises(websockets.ConnectionClosed) as info:
            await asyncio.wait_for(ws.recv(), 5)
        assert info.value.rcvd.code == 1008
    fresh = (await client.post(f"/v1/leases/{lid2}/view-ticket")).json()["ticket"]
    with pytest.raises(websockets.InvalidStatus):
        async with websockets.connect(url2, origin="https://evil.example") as ws:
            await ws.send(json.dumps({"ticket": fresh}))
    await until(lambda: env.gw.streams.viewers(lid2) == 0)
    await client.delete(f"/v1/leases/{lid2}")


async def test_live_screen_accepts_the_configured_website_origins(make_env: EnvFactory) -> None:
    env = await make_env(settings_kwargs={"gateway_extra": {"allowed_origins": ["HTTP://localhost:3400/"]}})
    await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"max_minutes": 1})).json()["lease_id"]
    url = f"ws://127.0.0.1:{env.port}/v1/leases/{lid}/stream"
    assert env.settings.gateway.allowed_origins == ["http://localhost:3400"]
    for origin in ("http://localhost:3400", env.url):  # the website's console, and the gateway's own origin
        ticket = (await client.post(f"/v1/leases/{lid}/view-ticket")).json()["ticket"]
        async with websockets.connect(url, origin=origin) as ws:
            await ws.send(json.dumps({"ticket": ticket}))
            assert isinstance(await asyncio.wait_for(ws.recv(), 5), bytes)
    ticket = (await client.post(f"/v1/leases/{lid}/view-ticket")).json()["ticket"]
    with pytest.raises(websockets.InvalidStatus):
        async with websockets.connect(url, origin="http://localhost:3401") as ws:
            await ws.send(json.dumps({"ticket": ticket}))
    await client.delete(f"/v1/leases/{lid}")


def test_stream_origins_and_their_validation() -> None:
    assert stream_origins("https://gw.example:8443/base", ["https://spare.example/", "https://GW.example:8443"]) == [
        "https://gw.example:8443", "https://spare.example"]
    with pytest.raises(ValueError, match="allowed_origins"):
        GatewayConfig(allowed_origins=["localhost:3400"])
    with pytest.raises(ValueError, match="allowed_origins"):
        GatewayConfig(allowed_origins=["http://localhost:3400/console"])


def test_view_tickets_are_bounded_per_lease_and_expire_from_the_oldest() -> None:
    """SEC-8: a lease holds at most MAX_TICKETS_PER_LEASE live view tickets (a new one replaces its oldest), expired
    tickets are dropped from the oldest end, and minting stays cheap with many live tickets (it used to rebuild the
    whole map on every call)."""
    now = [1_000_000]
    hub = StreamHub(lambda: now[0], [])
    lid, other = "ls_" + "0" * 24, "ls_" + "1" * 24
    tickets = [hub.issue(lid).ticket for _ in range(MAX_TICKETS_PER_LEASE + 1)]
    assert not hub.redeem(tickets[0], lid)  # replaced by the newest
    assert all(hub.redeem(ticket, lid) for ticket in tickets[1:])
    assert not hub.redeem(tickets[1], lid)  # single use
    wrong = hub.issue(lid).ticket
    assert not hub.redeem(wrong, other) and not hub.redeem(wrong, lid)  # bound to its lease, used up by the try
    for n in range(20_000):  # 5,000 leases with their 4 live tickets each
        hub.issue(f"ls_{n // MAX_TICKETS_PER_LEASE:024x}")
    started = time.perf_counter()
    for n in range(200):
        hub.issue(f"ls_{n:024x}")
    assert time.perf_counter() - started < 0.1
    now[0] += TICKET_TTL_MS
    last = hub.issue(lid).ticket
    assert len(hub._tickets) == 1 and hub.redeem(last, lid)  # noqa: SLF001 - every expired ticket is gone


async def test_view_tickets_are_rate_limited_per_account(env: Env) -> None:
    """SEC-8: an account mints 10 view tickets at once, then one per second (RATE_LIMITED)."""
    await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"max_minutes": 1})).json()["lease_id"]
    answers = [await client.post(f"/v1/leases/{lid}/view-ticket") for _ in range(11)]
    assert [answer.status_code for answer in answers] == [200] * 10 + [429]
    assert answers[-1].json()["error"] == "rate_limited"
    await client.delete(f"/v1/leases/{lid}")


async def test_relayed_nonces_are_budgeted_per_validator_and_phone(env: Env) -> None:
    """SEC-6: one permit holder cannot flood a phone's host (and its signer) through the relay: one nonce at a time
    per phone and NONCES_PER_PROBE_INTERVAL per probe interval, then RATE_LIMITED before the hub is used."""
    a, _b = await standard_hosts(env)
    await env.chain.add_stake(env.netuid, env.validator, 10 * RAO_PER_TAO)
    validator = signed(env, env.validator)
    await until(lambda: _status(validator, "/v1/relay/bundles", 200), within=8)
    asked: list[str] = []
    original = env.gw.hub.request_nonce

    async def counting(device_pub: str, nonce: str, validator_hotkey: str, wait_s: float) -> Any:
        asked.append(nonce)
        return await original(device_pub, nonce, validator_hotkey, wait_s)

    env.gw.hub.request_nonce = counting  # type: ignore[method-assign]
    body = {"device_pub": a.device_pubs[0], "validator_hotkey": env.validator.hotkey_ss58}
    flood = await asyncio.gather(*(validator.post("/v1/relay/nonce", json={**body, "nonce": secrets.token_hex(32)})
                                   for _ in range(30)))
    codes = [r.status_code for r in flood]
    assert codes.count(200) <= NONCES_PER_PROBE_INTERVAL and codes.count(429) >= 30 - NONCES_PER_PROBE_INTERVAL
    assert len(asked) == codes.count(200)  # refused requests never reached the host
    assert all(r.json()["error"] == "rate_limited" for r in flood if r.status_code == 429)
    other = await validator.post("/v1/relay/nonce", json={**body, "device_pub": a.device_pubs[1],
                                                         "nonce": secrets.token_hex(32)})
    assert other.status_code == 200  # the budget is per phone
