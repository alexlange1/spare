"""Payment rails: card (Stripe Checkout + signed webhooks, mocked HTTP), gamma (hotkey link + chain spends) and
the fake rail's refusal off dev networks."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest
from pydantic import ValidationError

from spare.chain.keys import dev_bundle
from spare.config import GatewayConfig, KeySpec, Network, Settings
from spare.gateway.auth import Account
from spare.gateway.billing import Billing
from spare.gateway.db import Database
from spare.gateway.errors import ApiError
from spare.gateway.keys import GatewayConfigError, load_keys, load_pepper
from spare.gateway.rails import FakeRail, WebhookSignatureError, stripe_signature, verify_stripe_signature
from spare.gateway.trust import build_trust
from spare.ledger.leaves import payment_ref
from spare.protocol.common import RAO_PER_TAO
from spare.protocol.ledger import PeriodFile, Rail
from spare.protocol.renter import ErrorCode

from .env import DEV, EnvFactory, phone, until

SECRET_KEY = "sk_test_" + "a" * 24
WEBHOOK_SECRET = "whsec_" + "b" * 32


def stripe_mock(seen: list[httpx.Request]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        form = parse_qs(request.content.decode())
        topup_id = form["client_reference_id"][0]
        return httpx.Response(200, json={"id": f"cs_test_{topup_id[3:]}", "object": "checkout.session",
                                         "url": f"https://checkout.stripe.com/c/pay/{topup_id}"})
    return httpx.MockTransport(handler)


def webhook(event: dict, secret: str = WEBHOOK_SECRET, at: int | None = None) -> tuple[bytes, dict[str, str]]:
    payload = json.dumps(event).encode()
    ts = int(time.time()) if at is None else at
    return payload, {"Stripe-Signature": f"t={ts},v1={stripe_signature(payload, secret, ts)}",
                     "Content-Type": "application/json"}


def checkout_event(event_id: str, kind: str, topup_id: str, session_id: str, cents: int) -> dict:
    return {"id": event_id, "type": kind, "data": {"object": {
        "id": session_id, "object": "checkout.session", "client_reference_id": topup_id,
        "metadata": {"topup_id": topup_id}, "amount_total": cents, "currency": "usd", "payment_status": "paid",
        "payment_intent": f"pi_{event_id}"}}}


async def test_card_and_gamma_rails(make_env: EnvFactory, tmp_path: Path) -> None:
    (tmp_path / "sk").write_text(SECRET_KEY)
    (tmp_path / "wh").write_text(WEBHOOK_SECRET)
    seen: list[httpx.Request] = []
    env = await make_env(
        settings_kwargs={"rails": [Rail.FAKE, Rail.GAMMA, Rail.CARD],
                         "gateway_extra": {"stripe_secret_key_file": tmp_path / "sk",
                                           "stripe_webhook_secret_file": tmp_path / "wh"}},
        app_kwargs={"stripe_transport": stripe_mock(seen)})
    gw = env.gw
    assert gw.card.enabled
    _key, client = await env.renter(topup_uusd=0)

    # ---- card: checkout session through the (mocked) Stripe API
    assert (await client.post("/v1/topups", json={"rail": "card", "amount_uusd": 100})).status_code == 422
    topup = (await client.post("/v1/topups", json={"rail": "card", "amount_uusd": 20_000_000})).json()
    assert topup["status"] == "pending" and topup["checkout_url"].startswith("https://checkout.stripe.com/")
    request = seen[-1]
    assert request.url.path == "/v1/checkout/sessions" and request.headers["Idempotency-Key"] == topup["topup_id"]
    assert request.headers["Authorization"] == f"Bearer {SECRET_KEY}"
    form = parse_qs(request.content.decode())
    assert form["line_items[0][price_data][unit_amount]"] == ["2000"] and form["mode"] == ["payment"]
    assert form["metadata[topup_id]"] == [topup["topup_id"]]
    session_id = f"cs_test_{topup['topup_id'][3:]}"

    anon = env.client()
    payload, headers = webhook(checkout_event("evt_1", "checkout.session.completed", topup["topup_id"],
                                              session_id, 2000))
    bad_payload, bad_headers = webhook(checkout_event("evt_1", "checkout.session.completed", topup["topup_id"],
                                                      session_id, 2000), "whsec_wrong")
    assert (await anon.post("/v1/stripe/webhook", content=bad_payload, headers=bad_headers)).status_code == 422
    stale_payload, stale_headers = webhook({"id": "evt_0", "type": "x", "data": {"object": {}}},
                                           at=int(time.time()) - 3600)
    assert (await anon.post("/v1/stripe/webhook", content=stale_payload, headers=stale_headers)).status_code == 422
    assert (await anon.post("/v1/stripe/webhook", content=payload, headers=headers)).json()["outcome"] == "credited"
    assert (await anon.post("/v1/stripe/webhook", content=payload, headers=headers)).json()["outcome"] == "duplicate"
    assert (await client.get(f"/v1/topups/{topup['topup_id']}")).json()["status"] == "credited"
    assert (await client.get("/v1/balance")).json()["balance_uusd"] == 20_000_000
    expired = (await client.post("/v1/topups", json={"rail": "card", "amount_uusd": 5_000_000})).json()
    payload, headers = webhook(checkout_event("evt_2", "checkout.session.expired", expired["topup_id"],
                                              f"cs_test_{expired['topup_id'][3:]}", 500))
    assert (await anon.post("/v1/stripe/webhook", content=payload, headers=headers)).json()["outcome"] == "failed"
    assert (await client.get("/v1/balance")).json()["balance_uusd"] == 20_000_000

    # ---- gamma: link a hotkey by signature, spend gamma on chain, get credited at finality
    renter = dev_bundle("//Spare/RenterCold", "//Spare/Renter", DEV)
    challenge = (await client.post("/v1/rails/gamma/challenge")).json()["challenge"]
    wrong = renter.coldkey.sign(challenge.encode()).hex()
    bad = await client.post("/v1/rails/gamma/link", json={"hotkey": renter.hotkey_ss58, "challenge": challenge,
                                                          "signature": wrong})
    assert bad.status_code == 401
    good_sig = renter.hotkey.sign(challenge.encode()).hex()
    linked = await client.post("/v1/rails/gamma/link", json={"hotkey": renter.hotkey_ss58, "challenge": challenge,
                                                             "signature": good_sig})
    assert linked.status_code == 200 and linked.json()["service_hotkey"] == env.owner.hotkey_ss58
    replay = await client.post("/v1/rails/gamma/link", json={"hotkey": renter.hotkey_ss58, "challenge": challenge,
                                                             "signature": good_sig})
    assert replay.status_code == 422  # challenges are single use
    _other_key, other = await env.renter(topup_uusd=0)
    theirs = (await other.post("/v1/rails/gamma/challenge")).json()["challenge"]
    taken = await other.post("/v1/rails/gamma/link", json={
        "hotkey": renter.hotkey_ss58, "challenge": theirs, "signature": renter.hotkey.sign(theirs.encode()).hex()})
    assert taken.status_code == 403

    chain = env.chain
    await chain.sudo_set(env.netuid, "gamma_enabled", True)
    assert (await chain.set_service(env.netuid, env.url, env.owner)).success
    await chain.fund(renter.coldkey_ss58, 10 * RAO_PER_TAO)
    assert (await chain.mint_gamma(env.netuid, renter, RAO_PER_TAO // 10)).success  # $40 of gamma
    spend = await chain.spend_gamma(env.netuid, env.owner.hotkey_ss58, renter.hotkey_ss58, 5 * 10**9 + 1_500)
    assert spend.success
    await until(lambda: _balance(client, 25_000_001), within=8)  # 1 unit = 0.001 uusd; fractions carry over
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    lid = (await client.post("/v1/leases", json={"max_minutes": 1})).json()["lease_id"]
    await asyncio.sleep(0.6)
    closed = (await client.delete(f"/v1/leases/{lid}")).json()
    leaf = closed["leaf"]
    assert leaf["rail"] == "gamma"  # gamma pays first
    async with gw.db.read() as tx:
        rail_ref = await tx.scalar("SELECT rail_ref FROM leases WHERE lease_id=?", (lid,))
    assert rail_ref.startswith(renter.hotkey_ss58 + ":")
    assert leaf["payment_ref"] == payment_ref(gw.pepper, Rail.GAMMA, rail_ref)
    period = leaf["period"]
    pf = await until(lambda: _period(client, period), within=8)
    assert pf.header.gamma_spent_cum == 5 * 10**9 + 1_500 and pf.header.gamma_block > 0
    assert host.sessions == {}


async def _balance(client: httpx.AsyncClient, expected: int) -> bool:
    return (await client.get("/v1/balance")).json()["balance_uusd"] == expected


async def _period(client: httpx.AsyncClient, period: int) -> PeriodFile | None:
    response = await client.get(f"/v1/ledger/periods/{period}")
    return PeriodFile.model_validate(response.json()) if response.status_code == 200 else None


def test_stripe_signature_scheme() -> None:
    payload = b'{"id":"evt"}'
    header = f"t=1000,v1={stripe_signature(payload, 'whsec_x', 1000)},v0=ignored"
    verify_stripe_signature(payload, header, "whsec_x", now_s=1100)
    for bad_header, now in ((header, 2000), (header.replace("v1=", "v2="), 1000), ("", 1000), ("t=x,v1=00", 1000)):
        with pytest.raises(WebhookSignatureError):
            verify_stripe_signature(payload, bad_header, "whsec_x", now_s=now)
    with pytest.raises(WebhookSignatureError):
        verify_stripe_signature(payload + b" ", header, "whsec_x", now_s=1000)


async def test_dev_only_features_are_refused_off_dev_networks(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="fake rail"):
        Settings(network=Network.TEST, gateway=GatewayConfig(rails=[Rail.FAKE]))
    with pytest.raises(ValidationError, match="dev key URIs"):
        Settings(network=Network.TEST, gateway=GatewayConfig(rails=[Rail.CARD], owner=KeySpec(dev_uri="//Alice")))
    testnet = Settings(network=Network.TEST, gateway=GatewayConfig(rails=[Rail.CARD]))
    db = Database(tmp_path / "x.sqlite3")
    rail = FakeRail(testnet, db, Billing(db, testnet.economics, lambda: 0, [Rail.CARD]), lambda: 0)
    assert not rail.enabled
    with pytest.raises(ApiError) as refused:
        await rail.create_topup(Account("acct_" + "0" * 16, "r"), 1_000)
    assert refused.value.code is ErrorCode.RAIL_DISABLED
    mock_without_fake = Settings(network=Network.MOCK, gateway=GatewayConfig(rails=[Rail.CARD]))
    assert not FakeRail(mock_without_fake, db, Billing(db, mock_without_fake.economics, lambda: 0, []),
                        lambda: 0).enabled
    with pytest.raises(GatewayConfigError, match="pepper"):
        load_pepper(testnet, tmp_path)
    with pytest.raises(GatewayConfigError, match="owner"):
        load_keys(testnet)
    dev = Settings(network=Network.MOCK, gateway=GatewayConfig(owner=KeySpec(dev_uri="//Spare/Owner"),
                                                               signing_key=KeySpec(dev_uri="//Spare/GatewayKey")))
    keys = load_keys(dev)
    with pytest.raises(GatewayConfigError, match="trust file"):
        build_trust(testnet, keys, None)
    forbidden = dev.model_copy(update={"forbidden_coldkeys": keys.owner.coldkey_ss58})
    with pytest.raises(Exception, match="forbidden"):
        load_keys(forbidden)
    mismatch = dev.model_copy(update={"gateway_key": keys.owner_hotkey})
    with pytest.raises(GatewayConfigError, match="gateway_key"):
        load_keys(mismatch)
