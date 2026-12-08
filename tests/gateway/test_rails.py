"""Payment rails: card (Stripe Checkout + signed webhooks, mocked HTTP), gamma (hotkey link + chain spends) and
the fake rail's refusal off dev networks."""

from __future__ import annotations

import asyncio
import json
import random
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
from spare.gateway.db import Database, Tx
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
    """A refund comes out of the payment's unspent card money first; a dispute for the rest refunds the card leases
    the payment paid for, most recent first, as adjustment leaves, and freezes the account. Replays change nothing, a
    refund reported before its payment's credit is applied when the credit arrives, and every card top-up asks for
    3-D Secure (N.3: also a renter's later ones)."""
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
    assert parse_qs(seen[-1].content.decode())["payment_method_options[card][request_three_d_secure]"] == ["any"]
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


def test_card_payments_pay_for_charges_oldest_first() -> None:
    """N.4: which payment paid for which lease follows from the card balance entries in order: a charge takes the
    oldest payments' unspent money first, waits for the next payment when nothing covers it, and a refund takes its
    own payment's unspent money."""
    funding = refunds.fifo_funding([
        ("credit", 1_000, "topup-1", "pi_1"),
        ("charge", -400, "ls_a", "ls_a"),
        ("credit", 500, "topup-2", "pi_2"),
        ("charge", -900, "ls_b", "ls_b"),  # 600 from pi_1, 300 from pi_2
        ("refund", -100, "refund:pi_2:100", "pi_2"),  # pi_2 has 100 left
        ("charge", -300, "ls_c", "ls_c"),  # 100 from pi_2, 200 wait
        ("credit", 700, "topup-3", "pi_3"),  # pays ls_c's 200 first
    ])
    assert funding.unspent == {"pi_1": 0, "pi_2": 0, "pi_3": 500}
    assert funding.leases == {"pi_1": {"ls_a": 400, "ls_b": 600}, "pi_2": {"ls_b": 300, "ls_c": 100},
                              "pi_3": {"ls_c": 200}}


async def test_a_dispute_takes_back_only_what_its_payment_paid_for(tmp_path: Path) -> None:
    """INC-ECO-6 part 1 (N.4): refunds follow the money. P1 paid for miner F's lease and P2 for miner H's (newer); a
    dispute of P1 takes back F's lease, never H's (it used to take P2's unspent money and the newest lease). A
    payment's unspent money goes first, and of a lease two payments paid for, each takes back only its part."""
    db = Database(tmp_path / "gateway.sqlite3")
    await db.open()
    try:
        billing = Billing(db, Economics(), lambda: 0, [Rail.CARD])
        f_miner, h_miner = (dev_bundle(f"//Spare/MinerCold/{i}", f"//Spare/Miner/{i}", DEV).hotkey_ss58
                            for i in range(2))
        leaf_f, leaf_h, shared = (card_leaf(1, 7, 60_000, f_miner, 1_000), card_leaf(2, 7, 60_000, h_miner, 1_000),
                                  card_leaf(3, 7, 60_000, f_miner, 1_000))

        async def account(n: int, entries: list[tuple[str, int, str]], leaves: list[LedgerLeaf]) -> str:
            account_id = f"acct_{n:016x}"
            async with db.transaction() as tx:
                await tx.execute("INSERT INTO accounts(account_id, renter_ref, created_ms) VALUES(?, ?, 0)",
                                 (account_id, account_id))
                for i, (kind, amount, ref) in enumerate(entries):
                    rail_ref = ref if kind == "charge" else f"pi_{ref}"
                    await tx.execute("INSERT INTO balance_entries(account_id, rail, kind, amount_uusd, ref, rail_ref, "
                                     "created_ms) VALUES(?, 'card', ?, ?, ?, ?, 0)",
                                     (account_id, kind, amount, ref if kind == "charge" else f"{account_id}:{i}",
                                      rail_ref))
                for leaf in leaves:
                    await tx.insert_leaf(leaf.lease_id, 0, leaf.period, leaf.model_dump_json(), 0)
            return account_id

        async def dispute(payment: str, amount: int) -> list[int]:
            """Dispute ``amount`` of ``payment``; returns the refund entries it took from the balance."""
            async with db.transaction() as tx:
                await refunds.record_dispute(tx, f"dp_{payment}", payment, amount, 0)
                await refunds.claw_back(tx, billing, payment, period=8, now_ms=0)
                return [int(r[0]) for r in await tx.all(
                    "SELECT amount_uusd FROM balance_entries WHERE kind='refund' AND rail_ref=?", (payment,))]

        await account(1, [("credit", 1_000, "p1"), ("charge", -1_000, leaf_f.lease_id), ("credit", 1_500, "p2"),
                          ("charge", -1_000, leaf_h.lease_id)], [leaf_f, leaf_h])
        assert await dispute("pi_p1", 1_000) == []  # P1 has nothing unspent left: F's lease pays it back
        assert await _adjustments(db) == [(leaf_f.lease_id, -1_000)]
        assert await dispute("pi_p2", 1_500) == [-500]  # P2's unspent 500, then H's lease
        assert await _adjustments(db) == [(leaf_f.lease_id, -1_000), (leaf_h.lease_id, -1_000)]

        await account(2, [("credit", 400, "p3"), ("credit", 600, "p4"), ("charge", -1_000, shared.lease_id)],
                      [shared])
        await dispute("pi_p4", 600)
        assert (shared.lease_id, -600) in await _adjustments(db)  # P4's part only (P3 paid the other 400)
    finally:
        await db.close()


async def test_a_payment_refunded_in_steps_takes_each_lease_its_part_once(tmp_path: Path) -> None:
    """R4 E3: Stripe reports a charge's cumulative refund, and every step used to start again at the newest lease the
    payment paid for, past the part it paid. P1 ($1 000) paid miner F's lease (600) and 400 of miner H's newer one; P2
    paid H's other 600. P1 refunded 400, then 800 in all: H's lease gives back P1's 400 once and F's lease the next
    400 (it used to be 800 from H and nothing from F). P2's full refund later still finds its own 600 in H's lease."""
    db = Database(tmp_path / "gateway.sqlite3")
    await db.open()
    try:
        billing = Billing(db, Economics(), lambda: 0, [Rail.CARD])
        f_miner, h_miner = (dev_bundle(f"//Spare/MinerCold/{i}", f"//Spare/Miner/{i}", DEV).hotkey_ss58
                            for i in range(2))
        leaf_f, leaf_h = card_leaf(1, 7, 60_000, f_miner, 600), card_leaf(2, 7, 60_000, h_miner, 1_000)
        account_id = "acct_0000000000000001"
        entries = [("credit", 1_000, "t1", "pi_p1"), ("charge", -600, leaf_f.lease_id, leaf_f.lease_id),
                   ("credit", 1_000, "t2", "pi_p2"), ("charge", -1_000, leaf_h.lease_id, leaf_h.lease_id)]
        async with db.transaction() as tx:
            await tx.execute("INSERT INTO accounts(account_id, renter_ref, created_ms) VALUES(?, ?, 0)",
                             (account_id, account_id))
            for kind, amount, ref, rail_ref in entries:
                await tx.execute("INSERT INTO balance_entries(account_id, rail, kind, amount_uusd, ref, rail_ref, "
                                 "created_ms) VALUES(?, 'card', ?, ?, ?, ?, 0)",
                                 (account_id, kind, amount, ref, rail_ref))
            for leaf in (leaf_f, leaf_h):
                await tx.insert_leaf(leaf.lease_id, 0, leaf.period, leaf.model_dump_json(), 0)
            funding = await refunds.card_funding(tx, account_id)
        assert funding.leases == {"pi_p1": {leaf_f.lease_id: 600, leaf_h.lease_id: 400},
                                  "pi_p2": {leaf_h.lease_id: 600}}

        async def refunded(payment: str, cumulative: int, period: int) -> list[tuple[str, int]]:
            async with db.transaction() as tx:
                await refunds.record_refund(tx, payment, cumulative, 0)
                await refunds.claw_back(tx, billing, payment, period=period, now_ms=0)
            return await _adjustments(db)

        assert await refunded("pi_p1", 400, 8) == [(leaf_h.lease_id, -400)]
        assert await refunded("pi_p1", 800, 8) == [(leaf_f.lease_id, -400), (leaf_h.lease_id, -400)]
        assert await refunded("pi_p1", 800, 9) == [(leaf_f.lease_id, -400), (leaf_h.lease_id, -400)]  # a replay
        assert await refunded("pi_p2", 1_000, 9) == [  # P2's unspent 400, then its 600 of H's lease
            (leaf_f.lease_id, -400), (leaf_h.lease_id, -400), (leaf_h.lease_id, -600)]
        assert await refunded("pi_p1", 1_000, 10) == [  # the rest of P1: what is left of its part of F's lease
            (leaf_f.lease_id, -400), (leaf_f.lease_id, -200), (leaf_h.lease_id, -400), (leaf_h.lease_id, -600)]
        async with db.read() as tx:
            taken = {(str(r[0]), str(r[1])): int(r[2]) for r in await tx.all(
                "SELECT payment_intent, lease_id, taken_uusd FROM card_refund_leases")}
            refund_entries = [int(r[0]) for r in await tx.all(
                "SELECT amount_uusd FROM balance_entries WHERE kind='refund' ORDER BY id")]
        assert taken == {("pi_p1", leaf_h.lease_id): 400, ("pi_p1", leaf_f.lease_id): 600,
                         ("pi_p2", leaf_h.lease_id): 600}
        assert refund_entries == [-400]  # every refunded micro-dollar was taken back once: 400 + 1 000 + 600 = 2 000
    finally:
        await db.close()


async def _adjustments(db: Database) -> list[tuple[str, int]]:
    async with db.read() as tx:
        rows = await tx.all("SELECT leaf_json FROM leaves WHERE adj_seq > 0 ORDER BY lease_id, adj_seq")
    return [(leaf.lease_id, leaf.amount_uusd) for leaf in (LedgerLeaf.model_validate_json(r[0]) for r in rows)]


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


class ScriptedSpends:
    """A chain whose gamma spends at the service hotkey the test sets (zeros are left out, as on chain)."""

    def __init__(self) -> None:
        self.spends: dict[str, int] = {}
        self.block = 0

    async def finalized_block(self) -> int:
        self.block += 1
        return self.block

    async def gamma_spends(self, netuid: int, service_hotkey: str, block: int) -> dict[str, int]:
        return {hotkey: units for hotkey, units in sorted(self.spends.items()) if units}


async def _gamma_rail(tmp_path: Path, chain: ScriptedSpends,
                      links: dict[str, tuple[str, int]]) -> tuple[GammaRail, Database]:
    """A gamma rail on a new database whose ``links`` are hotkey -> (account, spent units so far)."""
    settings = Settings(network=Network.MOCK, gateway=GatewayConfig(rails=[Rail.GAMMA]))
    db = Database(tmp_path / "gamma.sqlite3")
    await db.open()
    async with db.transaction() as tx:
        for account in sorted({account for account, _units in links.values()}):
            await tx.execute("INSERT INTO accounts(account_id, renter_ref, created_ms) VALUES(?, ?, 0)",
                             (account, account))
        for hotkey, (account, units) in links.items():
            await tx.execute("INSERT INTO gamma_links(hotkey, account_id, linked_ms, spent_units) VALUES(?, ?, 0, ?)",
                             (hotkey, account, units))
    billing = Billing(db, settings.economics, lambda: 0, [Rail.GAMMA])
    return GammaRail(settings, db, billing, chain, lambda: 0, service_hotkey="5Service"), db  # type: ignore[arg-type]


async def test_a_gamma_poll_reads_only_the_links_of_hotkeys_that_spent(tmp_path: Path,
                                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    """INC-SEC-7: links cost nothing to make, so a poll must not walk them all inside its write transaction: it reads
    the link rows of the hotkeys that spent, by key, and keeps the cumulative spend as a running sum."""
    chain = ScriptedSpends()
    links = {f"5Link{i:05d}": (f"acct_{i % 3:016x}", 0) for i in range(2_000)}
    rail, db = await _gamma_rail(tmp_path, chain, links)
    read: list[int] = []
    original = Tx.all

    async def counting(self: Tx, sql: str, params: Any = ()) -> list[Any]:
        rows = await original(self, sql, params)
        read.append(len(rows))
        return rows

    monkeypatch.setattr(Tx, "all", counting)
    try:
        chain.spends = {"5Link00007": 2_500, "5Link01234": 999, "5NotLinked": 10**6}
        assert await rail.poll_once() == 1  # 999 units are not a whole uusd yet
        assert sum(read) == 2
        async with db.read() as tx:
            assert await tx.get_meta(META_SPENT_CUM) == str((2_500 + 999) // 1_000)
    finally:
        await db.close()


@pytest.mark.parametrize("seed", range(4))
async def test_gamma_credits_match_the_full_scan(tmp_path: Path, seed: int) -> None:
    """INC-SEC-7: random spends (some going down, some by hotkeys nobody linked) give the credits and the cumulative
    spend of the full scan of every link, also when the running sum starts from links with earlier spends."""
    rng = random.Random(seed)  # noqa: S311 - reproducible spends, not crypto
    linked = {f"5Link{i:02d}": (f"acct_{i % 3:016x}", rng.choice([0, 0, rng.randrange(5_000)])) for i in range(12)}
    chain = ScriptedSpends()
    rail, db = await _gamma_rail(tmp_path, chain, linked)
    units = {hotkey: spent for hotkey, (_account, spent) in linked.items()}
    expected = {account: 0 for account, _units in linked.values()}
    on_chain = dict(units) | {f"5Stranger{i}": 0 for i in range(3)}
    try:
        for _ in range(15):
            for hotkey in on_chain:
                step = rng.randrange(-500, 3_000) if rng.random() < 0.6 else 0
                on_chain[hotkey] = max(0, on_chain[hotkey] + step)
            chain.spends = dict(on_chain)
            await rail.poll_once()
            for hotkey, (account, _start) in linked.items():  # the full scan, link by link
                before, spent = units[hotkey], on_chain[hotkey]
                if spent > before:
                    expected[account] += spent // 1_000 - before // 1_000
                    units[hotkey] = spent
        for account, amount in expected.items():
            assert (await rail._billing.balance(account)).balance_uusd == amount  # noqa: SLF001
        async with db.read() as tx:
            assert await tx.get_meta(META_SPENT_CUM) == str(sum(units.values()) // 1_000)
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
