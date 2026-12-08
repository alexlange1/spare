"""Payment rails: card (Stripe Checkout + signed webhooks, mocked HTTP), gamma (hotkey link + chain spends) and
the fake rail's refusal off dev networks."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from pydantic import ValidationError

from spare.chain.fake import FakeChain
from spare.chain.keys import dev_bundle
from spare.config import Economics, GatewayConfig, KeySpec, Network, Settings
from spare.gateway import refunds
from spare.gateway.auth import Account
from spare.gateway.billing import Billing
from spare.gateway.db import Database
from spare.gateway.errors import ApiError
from spare.gateway.keys import GatewayConfigError, load_keys, load_pepper
from spare.gateway.rails import FakeRail, GammaRail, WebhookSignatureError, stripe_signature, verify_stripe_signature
from spare.gateway.rails.gamma import META_SPENT_CUM
from spare.gateway.trust import build_trust
from spare.ledger.leaves import payment_ref
from spare.protocol.common import RAO_PER_TAO
from spare.protocol.leases import EndReason
from spare.protocol.ledger import LeafKind, LedgerLeaf, PeriodFile, Rail
from spare.protocol.renter import ErrorCode, GammaLinkRequest

from .env import DEV, Env, EnvFactory, phone, until
from .test_buyback import card_leaf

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
    assert pf.header.gamma_spent_cum_uusd == 5_000_001 and pf.header.gamma_block > 0  # 10^3 units per uusd
    files = [await _period(client, p) for p in range(gw.ledger.first_period, period + 1)]
    gamma = sum(f.header.revenue_uusd.get("gamma", 0) for f in files if f is not None)
    assert pf.header.gamma_revenue_cum_uusd == gamma == leaf["amount_uusd"]  # every period's gamma revenue so far
    assert host.sessions == {}


async def _balance(client: httpx.AsyncClient, expected: int) -> bool:
    return (await client.get("/v1/balance")).json()["balance_uusd"] == expected


def charge_event(event_id: str, payment_intent: str, *, refunded_cents: int) -> dict:
    return {"id": event_id, "type": "charge.refunded", "data": {"object": {
        "id": f"ch_{payment_intent}", "object": "charge", "payment_intent": payment_intent, "amount": 2000,
        "amount_refunded": refunded_cents, "currency": "usd"}}}


def dispute_event(event_id: str, payment_intent: str, *, cents: int) -> dict:
    return {"id": event_id, "type": "charge.dispute.created", "data": {"object": {
        "id": f"dp_{event_id}", "object": "dispute", "charge": f"ch_{payment_intent}", "payment_intent": payment_intent,
        "amount": cents, "currency": "usd"}}}


async def test_card_refunds_and_disputes_take_the_money_back(make_env: EnvFactory, tmp_path: Path) -> None:
    """A refund comes out of the renter's unspent card balance first; a dispute for the rest refunds its card leases,
    most recent first, as adjustment leaves, and freezes the account. Replays change nothing, a refund reported
    before its payment's credit is applied when the credit arrives, and only a renter's first card top-up asks for
    3-D Secure."""
    (tmp_path / "sk").write_text(SECRET_KEY)
    (tmp_path / "wh").write_text(WEBHOOK_SECRET)
    seen: list[httpx.Request] = []
    env = await make_env(
        settings_kwargs={"rails": [Rail.FAKE, Rail.CARD],
                         "gateway_extra": {"stripe_secret_key_file": tmp_path / "sk",
                                           "stripe_webhook_secret_file": tmp_path / "wh"}},
        app_kwargs={"stripe_transport": stripe_mock(seen)})
    anon = env.client()

    async def deliver(event: dict) -> str:
        payload, headers = webhook(event)
        return str((await anon.post("/v1/stripe/webhook", content=payload, headers=headers)).json()["outcome"])

    _key, client = await env.renter(topup_uusd=0)
    topup = (await client.post("/v1/topups", json={"rail": "card", "amount_uusd": 20_000_000})).json()
    assert parse_qs(seen[-1].content.decode())["payment_method_options[card][request_three_d_secure]"] == ["any"]
    assert await deliver(checkout_event("evt_1", "checkout.session.completed", topup["topup_id"],
                                        f"cs_test_{topup['topup_id'][3:]}", 2000)) == "credited"
    await client.post("/v1/topups", json={"rail": "card", "amount_uusd": 5_000_000})
    assert "payment_method_options[card][request_three_d_secure]" not in parse_qs(seen[-1].content.decode())
    await env.add_host(0, [phone(0)])
    await env.admitted(1)
    leaves = []
    for _ in range(2):
        lid = (await client.post("/v1/leases", json={"max_minutes": 1})).json()["lease_id"]
        await asyncio.sleep(0.6)
        leaves.append((await client.delete(f"/v1/leases/{lid}")).json()["leaf"])
    assert all(leaf["rail"] == "card" and leaf["amount_uusd"] > 0 for leaf in leaves)
    spent = sum(leaf["amount_uusd"] for leaf in leaves)

    # $10 refunded: the unspent balance covers it, no lease is touched
    assert await deliver(charge_event("evt_2", "pi_evt_1", refunded_cents=1000)) == "refunded"
    assert await deliver(charge_event("evt_2", "pi_evt_1", refunded_cents=1000)) == "duplicate"
    assert await deliver(charge_event("evt_3", "pi_evt_1", refunded_cents=500)) == "refunded"  # older, smaller
    assert (await client.get("/v1/balance")).json()["balance_uusd"] == 10_000_000 - spent
    async with env.gw.db.read() as tx:
        assert await tx.scalar("SELECT COUNT(*) FROM leaves WHERE adj_seq > 0") == 0

    # the rest is disputed: what is left of the balance, then the two leases, newest first
    assert await deliver(dispute_event("evt_4", "pi_evt_1", cents=1000)) == "disputed"
    assert (await client.get("/v1/balance")).status_code == 403  # frozen
    async with env.gw.db.read() as tx:
        balance = await tx.scalar("SELECT SUM(amount_uusd) FROM balance_entries WHERE rail='card'")
        refunds = await tx.all("SELECT amount_uusd FROM balance_entries WHERE kind='refund' ORDER BY id")
        adjustments = [LedgerLeaf.model_validate_json(r[0]) for r in await tx.all(
            "SELECT leaf_json FROM leaves WHERE adj_seq > 0 ORDER BY lease_id")]
    assert balance == 0 and [r[0] for r in refunds] == [-10_000_000, -(10_000_000 - spent)]
    assert sorted((a.lease_id, a.amount_uusd, a.ref_period) for a in adjustments) == sorted(
        (leaf["lease_id"], -leaf["amount_uusd"], leaf["period"]) for leaf in leaves)
    assert await deliver(dispute_event("evt_5", "pi_evt_1", cents=2000)) == "disputed"  # capped at the payment
    async with env.gw.db.read() as tx:
        assert await tx.scalar("SELECT COUNT(*) FROM leaves WHERE adj_seq > 0") == 2

    # a refund reported before the payment's credit
    _key2, other = await env.renter(topup_uusd=0)
    late = (await other.post("/v1/topups", json={"rail": "card", "amount_uusd": 20_000_000})).json()
    assert await deliver(charge_event("evt_6", "pi_evt_7", refunded_cents=500)) == "refunded"
    assert await deliver(checkout_event("evt_7", "checkout.session.completed", late["topup_id"],
                                        f"cs_test_{late['topup_id'][3:]}", 2000)) == "credited"
    assert (await other.get("/v1/balance")).json()["balance_uusd"] == 15_000_000


async def _card_env(make_env: EnvFactory, tmp_path: Path, seen: list[httpx.Request]) -> Env:
    (tmp_path / "sk").write_text(SECRET_KEY)
    (tmp_path / "wh").write_text(WEBHOOK_SECRET)
    return await make_env(
        settings_kwargs={"rails": [Rail.FAKE, Rail.CARD],
                         "gateway_extra": {"stripe_secret_key_file": tmp_path / "sk",
                                           "stripe_webhook_secret_file": tmp_path / "wh"}},
        app_kwargs={"stripe_transport": stripe_mock(seen)})


async def test_a_lease_open_at_a_dispute_gives_back_its_unpaid_charge(make_env: EnvFactory, tmp_path: Path) -> None:
    """G.3: a dispute takes the card balance back whole, money an open lease holds in its reservation included. The
    frozen renter never pays again, so when that lease ends, the part of its charge the card balance no longer covers
    was paid with disputed money and is taken back from the lease as an adjustment leaf (at most its amount). A
    partial dispute whose rest of the balance pays for the lease takes nothing from it."""
    env = await _card_env(make_env, tmp_path, [])
    anon = env.client()

    async def deliver(event: dict) -> str:
        payload, headers = webhook(event)
        return str((await anon.post("/v1/stripe/webhook", content=payload, headers=headers)).json()["outcome"])

    await env.add_host(0, [phone(0)])
    await env.admitted(1)

    async def disputed_while_open(n: int, disputed_cents: int) -> tuple[LedgerLeaf, list[LedgerLeaf]]:
        _key, client = await env.renter(topup_uusd=0)
        topup = (await client.post("/v1/topups", json={"rail": "card", "amount_uusd": 20_000_000})).json()
        assert await deliver(checkout_event(f"evt_c{n}", "checkout.session.completed", topup["topup_id"],
                                            f"cs_test_{topup['topup_id'][3:]}", 2000)) == "credited"
        lid = (await client.post("/v1/leases", json={"max_minutes": 1})).json()["lease_id"]
        await asyncio.sleep(0.6)
        assert await deliver(dispute_event(f"evt_d{n}", f"pi_evt_c{n}", cents=disputed_cents)) == "disputed"
        assert (await client.delete(f"/v1/leases/{lid}")).status_code == 403  # frozen: it cannot even release it
        closed = await env.gw.leases.end(env.gw.leases._live[lid], EndReason.EXPIRED)  # noqa: SLF001
        assert closed.leaf is not None and closed.leaf.rail is Rail.CARD and closed.leaf.amount_uusd > 0
        async with env.gw.db.read() as tx:
            adjustments = [LedgerLeaf.model_validate_json(r[0]) for r in await tx.all(
                "SELECT leaf_json FROM leaves WHERE lease_id=? AND adj_seq > 0", (lid,))]
        return closed.leaf, adjustments

    leaf, adjustments = await disputed_while_open(1, 2000)  # the whole payment: nothing paid for the lease
    assert [(a.kind, a.adj_seq, a.amount_uusd, a.ref_period, a.period) for a in adjustments] == [
        (LeafKind.ADJUSTMENT, 1, -leaf.amount_uusd, leaf.period, leaf.period)]
    _leaf, adjustments = await disputed_while_open(2, 1000)  # half: the other half pays for the lease
    assert adjustments == []


async def test_only_the_charge_the_frozen_balance_does_not_cover_is_taken_back(tmp_path: Path) -> None:
    """G.3, unit: of a card lease's charge of 1 300 exactly the part below a zero card balance is taken back, never
    more than the lease's amount, and nothing from an account that is not frozen."""
    db = Database(tmp_path / "gateway.sqlite3")
    await db.open()
    try:
        billing = Billing(db, Economics(), lambda: 0, [Rail.CARD])
        miner = dev_bundle("//Spare/MinerCold/0", "//Spare/Miner/0", DEV).hotkey_ss58
        cases = [  # frozen, card balance entries before the lease's charge, what is taken back
            (False, [("credit", 1_000), ("refund", -1_000)], 0),
            (True, [("credit", 1_000)], 300),  # the rest of the balance pays 1 000 of it
            (True, [("credit", 1_000), ("refund", -1_000), ("charge", -2_000)], 1_300),  # never more than the lease
        ]
        leaves = [card_leaf(n, 7, 60_000, miner, 1_300) for n in range(len(cases))]
        async with db.transaction() as tx:
            for n, ((frozen, entries, taken), leaf) in enumerate(zip(cases, leaves, strict=True)):
                account = f"acct_{n:016x}"
                await tx.execute("INSERT INTO accounts(account_id, renter_ref, created_ms, frozen) VALUES(?, ?, 0, ?)",
                                 (account, account, int(frozen)))
                for i, (kind, amount) in enumerate([*entries, ("charge", -leaf.amount_uusd)]):
                    await tx.execute("INSERT INTO balance_entries(account_id, rail, kind, amount_uusd, ref, rail_ref, "
                                     "created_ms) VALUES(?, 'card', ?, ?, ?, 'pi_1', 0)", (account, kind, amount,
                                                                                         f"{account}:{i}"))
                assert await refunds.take_back_unpaid(tx, billing, account, leaf) == taken, n
            adjustments = [LedgerLeaf.model_validate_json(r[0]) for r in await tx.all(
                "SELECT leaf_json FROM leaves WHERE adj_seq > 0 ORDER BY lease_id")]
        assert [(a.lease_id, a.adj_seq, a.amount_uusd, a.period, a.ref_period) for a in adjustments] == [
            (leaves[1].lease_id, 1, -300, 7, 7), (leaves[2].lease_id, 1, -1_300, 7, 7)]
    finally:
        await db.close()


async def test_card_top_ups_are_rate_limited_per_account(make_env: EnvFactory, tmp_path: Path) -> None:
    """SEC-8: every card top-up opens a Stripe Checkout session, so an account gets 5 at once and then one per 10 s
    (RATE_LIMITED before Stripe is called); other accounts are not affected."""
    seen: list[httpx.Request] = []
    env = await _card_env(make_env, tmp_path, seen)
    _key, client = await env.renter(topup_uusd=0)
    body = {"rail": "card", "amount_uusd": 1_000_000}
    answers = [await client.post("/v1/topups", json=body) for _ in range(6)]
    assert [answer.status_code for answer in answers] == [200] * 5 + [429] and len(seen) == 5
    assert answers[-1].json()["error"] == "rate_limited"
    _other_key, other = await env.renter(topup_uusd=0)
    assert (await other.post("/v1/topups", json=body)).status_code == 200 and len(seen) == 6


async def _period(client: httpx.AsyncClient, period: int) -> PeriodFile | None:
    response = await client.get(f"/v1/ledger/periods/{period}")
    return PeriodFile.model_validate(response.json()) if response.status_code == 200 else None


class CountingChain:
    """A FakeChain that counts the gamma reads."""

    def __init__(self, inner: FakeChain) -> None:
        self.inner = inner
        self.calls: list[str] = []

    def __getattr__(self, name: str) -> Any:
        if name.startswith("gamma_"):
            self.calls.append(name)
        return getattr(self.inner, name)


async def test_gamma_links_are_capped_and_polled_in_one_read(tmp_path: Path) -> None:
    chain = FakeChain()
    owner = dev_bundle("//Spare/Owner", "//Spare/Owner", DEV)
    await chain.fund(owner.coldkey_ss58, 2_000 * RAO_PER_TAO)
    netuid = await chain.ensure_subnet(owner)
    await chain.sudo_set(netuid, "gamma_enabled", True)
    await chain.set_tao_usd(400_000_000)
    assert (await chain.set_service(netuid, "https://gateway.spare.test/services", owner)).success
    settings = Settings(network=Network.MOCK, netuid=netuid, gateway=GatewayConfig(rails=[Rail.GAMMA]))
    db = Database(tmp_path / "gamma.sqlite3")
    await db.open()
    counting = CountingChain(chain)
    billing = Billing(db, settings.economics, lambda: 0, [Rail.GAMMA])
    rail = GammaRail(settings, db, billing, counting, lambda: 0, service_hotkey=owner.hotkey_ss58)  # type: ignore[arg-type]
    accounts = [Account(f"acct_{i:016x}", f"r{i}") for i in range(3)]
    async with db.transaction() as tx:
        for account in accounts:
            await tx.execute("INSERT INTO accounts(account_id, renter_ref, created_ms) VALUES(?, ?, 0)",
                             (account.account_id, account.renter_ref))
    try:
        # at most 5 open challenges per account
        challenges = [rail.challenge(accounts[0]) for _ in range(5)]
        with pytest.raises(ApiError) as too_many:
            rail.challenge(accounts[0])
        assert too_many.value.code is ErrorCode.RATE_LIMITED
        rail.challenge(accounts[1])  # other accounts are not affected

        # at most 5 linked hotkeys per account; using a challenge frees its slot
        renters = [dev_bundle(f"//Spare/RenterCold/{i}", f"//Spare/Renter/{i}", DEV) for i in range(7)]
        for renter, challenge in zip(renters, challenges, strict=False):
            text = challenge.challenge
            await rail.link(accounts[0], GammaLinkRequest(hotkey=renter.hotkey_ss58, challenge=text,
                                                          signature=renter.hotkey.sign(text.encode()).hex()))
        text = rail.challenge(accounts[0]).challenge
        with pytest.raises(ApiError) as capped:
            await rail.link(accounts[0], GammaLinkRequest(hotkey=renters[5].hotkey_ss58, challenge=text,
                                                          signature=renters[5].hotkey.sign(text.encode()).hex()))
        assert capped.value.code is ErrorCode.FORBIDDEN
        text = rail.challenge(accounts[2]).challenge
        await rail.link(accounts[2], GammaLinkRequest(hotkey=renters[6].hotkey_ss58, challenge=text,
                                                      signature=renters[6].hotkey.sign(text.encode()).hex()))

        # one chain read per poll, however many hotkeys are linked
        for renter in (renters[0], renters[3], renters[6]):
            await chain.fund(renter.coldkey_ss58, 10 * RAO_PER_TAO)
            assert (await chain.mint_gamma(netuid, renter, RAO_PER_TAO)).success
        for renter, units in ((renters[0], 2 * 10**9 + 999), (renters[3], 10**9), (renters[6], 3_000)):
            assert (await chain.spend_gamma(netuid, owner.hotkey_ss58, renter.hotkey_ss58, units)).success
        await chain.mine(3)
        assert await rail.poll_once() == 3
        assert counting.calls == ["gamma_spends"]
        assert (await billing.balance(accounts[0].account_id)).balance_uusd == 3_000_000
        assert (await billing.balance(accounts[2].account_id)).balance_uusd == 3
        async with db.read() as tx:
            assert await tx.get_meta(META_SPENT_CUM) == str((3 * 10**9 + 3_999) // 1_000)
        assert await rail.poll_once() == 0 and counting.calls == ["gamma_spends"] * 2
    finally:
        await db.close()


async def test_gamma_link_requests_are_rate_limited_per_account(env: Env) -> None:
    _key, client = await env.renter(topup_uusd=0)
    bad = {"hotkey": env.owner.hotkey_ss58, "challenge": "spare-link:v1:x", "signature": "00" * 64}
    answers = [(await client.post("/v1/rails/gamma/link", json=bad)).status_code for _ in range(11)]
    assert answers == [422] * 10 + [429]
    _key2, other = await env.renter(topup_uusd=0)
    assert (await other.post("/v1/rails/gamma/challenge")).status_code == 200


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
