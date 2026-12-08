"""Ledger periods: close, sign, chain, commit on the fake chain, and serve everything validators recompute."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from spare.crypto.merkle import sorted_ascii_root
from spare.gateway import leases as lease_module
from spare.gateway.util import DAY_MS
from spare.ledger.leaves import available_root
from spare.ledger.period import verify_period_file
from spare.ledger.receipts import verify_receipts
from spare.protocol.common import ZERO_HASH
from spare.protocol.ledger import AvailableEntry, PeriodFile, commitment_payload, parse_commitment_payload
from spare.protocol.receipts import Receipt
from spare.protocol.renter import LeaseClosed
from spare.protocol.status import LedgerHead, PeriodVerdict

from .env import Env, phone, until


async def test_period_files_commitments_and_reads(env: Env) -> None:
    host = await env.add_host(0, [phone(0), phone(1)])
    await env.admitted(2)
    gw = env.gw
    period_ms = gw.ledger.period_ms
    _key, client = await env.renter()
    _key2, other = await env.renter()
    assert (await client.get("/v1/ledger/head")).status_code == 404

    lease = (await client.post("/v1/leases", json={"model": "pixel-8a", "max_minutes": 1})).json()
    await asyncio.sleep(0.7)
    closed = LeaseClosed.model_validate((await client.delete(f"/v1/leases/{lease['lease_id']}")).json())
    assert closed.leaf is not None
    period = closed.leaf.period
    assert period == closed.lease.ended_ms // period_ms
    # The second renter wants a model no phone on the network attests: no demand class at all.
    assert (await other.post("/v1/leases", json={"model": "pixel-10"})).status_code == 409
    unmet_period = gw.clock() // period_ms

    await until(lambda: _committed(gw, max(period, unmet_period)), within=8)
    head = LedgerHead.model_validate((await client.get("/v1/ledger/head")).json())
    assert head.period >= period and head.committed

    pf = PeriodFile.model_validate((await client.get(f"/v1/ledger/periods/{period}")).json())
    prev = ZERO_HASH if period == gw.ledger.first_period else \
        PeriodFile.model_validate((await client.get(f"/v1/ledger/periods/{period - 1}")).json()).header_hash
    verdict, check = verify_period_file(pf, gw.keys.gateway_key, prev, expected_period=period,
                                        expected_period_ms=period_ms, expected_netuid=env.netuid)
    assert verdict is PeriodVerdict.GOOD, check.problems
    assert pf.header.gateway_key == gw.keys.gateway_key
    index = next(i for i, leaf in enumerate(pf.leaves) if leaf.lease_id == lease["lease_id"])
    assert pf.leaves[index] == closed.leaf
    assert pf.header.revenue_uusd == {"fake": closed.leaf.amount_uusd}
    assert closed.lease.started_ms is not None  # the renter counts as served in the period the lease went active
    active_period = closed.lease.started_ms // period_ms
    active_pf = PeriodFile.model_validate((await client.get(f"/v1/ledger/periods/{active_period}")).json())
    assert active_pf.header.demand["pixel-8a"].served_renters == 1

    receipts = [Receipt.model_validate(r) for r in
                (await client.get(f"/v1/ledger/periods/{period}/leaves/{index}/receipts")).json()]
    assert receipts == closed.receipts
    spki = gw.registry.get(closed.leaf.device_pub).identity_spki_der
    assert verify_receipts(receipts, spki, pf.leaves[index], 500, 500).ok
    candidates = (await client.get(f"/v1/ledger/periods/{period}/leaves/{index}/candidates")).json()
    assert candidates == sorted(candidates) and len(candidates) == 2
    assert sorted_ascii_root(candidates) == pf.leaves[index].candidates_root
    available = [AvailableEntry.parse(e) for e in (await client.get(f"/v1/ledger/periods/{period}/available")).json()]
    assert available_root(available) == pf.header.available_root and len(available) == pf.header.available_count
    rented = next(e for e in available if e.device_pub == closed.leaf.device_pub)
    assert (rented.leases, rented.failures) == (1, 0)  # the lease ended in this period on this phone
    assert 0 < rented.admitted_ms <= pf.header.up_ms <= period_ms
    assert (await client.get(f"/v1/ledger/periods/{period}/leaves/99/receipts")).status_code == 404
    assert (await client.get(f"/v1/ledger/periods/{head.period + 50}")).status_code == 404

    # Every period since the gateway's first has a header (empty ones too), chained by prev and committed.
    head_block = await env.chain.current_block()
    history = await env.chain.commitment_history(env.netuid, gw.keys.owner_hotkey, 0, head_block)
    committed = {parse_commitment_payload(c.data)[0]: (c.block, c.data) for c in history}
    expected_prev = ZERO_HASH
    for p in range(gw.ledger.first_period, head.period + 1):
        file = PeriodFile.model_validate((await client.get(f"/v1/ledger/periods/{p}")).json())
        assert file.header.prev == expected_prev
        expected_prev = file.header_hash
        if p in committed:
            assert committed[p][1] == commitment_payload(p, file.header_hash)
            assert file.commit_block == committed[p][0]
    assert period in committed
    blocks = [committed[p][0] for p in sorted(committed)]
    assert blocks == sorted(blocks) and len(set(blocks)) == len(blocks)  # one commitment per block, oldest first
    # Commitments land within the deadline of the fake chain's timestamps.
    block_ts = await env.chain.block_timestamp_ms(committed[period][0])
    assert block_ts <= (period + 1) * period_ms + gw.settings.timing.ledger_grace_s * 1000 + 3_000

    # Demand classes are attested models only; the window sums distinct renters.
    for p in range(gw.ledger.first_period, head.period + 1):
        file = PeriodFile.model_validate((await client.get(f"/v1/ledger/periods/{p}")).json())
        assert "pixel-10" not in file.header.demand and "pixel-10" not in file.header.demand_window
    last = PeriodFile.model_validate((await client.get(f"/v1/ledger/periods/{head.period}")).json())
    assert last.header.demand_window["pixel-8a"].served_renters == 1
    assert host.sessions == {}


async def _committed(gw: object, period: int) -> bool:
    head = await gw.ledger.head()  # type: ignore[attr-defined]
    if head is None or head.period < period:
        return False
    async with gw.db.read() as tx:  # type: ignore[attr-defined]
        row = await tx.commitment(period)
    return row is not None and row["status"] == "committed"


async def renter(env: Env, *, funded: bool = True, paid: bool = False) -> httpx.AsyncClient:
    """A new renter, with a fake top-up when ``funded``; ``paid``: that top-up was credited two days ago (it has paid
    before)."""
    created = (await env.client().post("/v1/accounts")).json()
    client = env.client(created["api_key"])
    if funded:
        assert (await client.post("/v1/topups", json={"rail": "fake", "amount_uusd": 10_000_000})).status_code == 200
    if paid:
        async with env.gw.db.transaction() as tx:
            await tx.execute("UPDATE balance_entries SET created_ms = created_ms - ? WHERE account_id=?",
                             (2 * DAY_MS, created["account_id"]))
    return client


async def test_demand_counts_filter_requests_and_real_shortages_only(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    """ECO-12, PB-7, ECO2-4: a renter is served once a lease it asked for by filter is active (not at allocation, and
    never for a named device_pub, which is what hidden jobs use). Unmet demand needs a model that phones attest
    without a free phone for SOLD_OUT_MIN_MS, the full reservation and a renter who paid before: a country or Android
    filter, or one busy named phone, is not a shortage. A lease end counts on its phone, a refused session as a
    failure."""
    monkeypatch.setattr(lease_module, "SOLD_OUT_MIN_MS", 500)
    host = await env.add_host(0, [phone(0), phone(1), phone(2, "Pixel 9")])
    await env.admitted(3)
    pixel_9 = host.device_pubs[2]
    gw = env.gw
    first_period = gw.clock() // gw.ledger.period_ms

    refused = await renter(env)
    host.faults.refuse_sessions = True
    failed = (await refused.post("/v1/leases", json={"model": "pixel-8a", "max_minutes": 1})).json()
    assert failed["status"] == "failed"  # allocated, never active: not served
    host.faults.refuse_sessions = False
    served = await renter(env)
    leased = (await served.post("/v1/leases", json={"model": "pixel-8a", "max_minutes": 1})).json()
    assert leased["status"] == "active"
    by_pub = await (await renter(env)).post("/v1/leases", json={"device_pub": pixel_9, "max_minutes": 1})
    assert by_pub.json()["status"] == "active"
    for request in ({"model": "pixel-8a", "country": "ZZ"}, {"model": "pixel-8a", "android_min": 100},
                    {"device_pub": leased["device_pub"]}):  # one pixel-8a is still free
        client = await renter(env, paid=True)
        assert (await client.post("/v1/leases", json={"max_minutes": 1, **request})).status_code == 409
    asking = [await renter(env, funded=funded, paid=paid) for funded, paid in ((True, True), (False, True),
                                                                                (True, False), (True, True))]
    second = await renter(env)
    assert (await second.post("/v1/leases", json={"model": "pixel-8a", "max_minutes": 1})).json()["status"] == "active"
    sold_out = await asking[0].post("/v1/leases", json={"model": "pixel-8a", "max_minutes": 1})
    assert sold_out.status_code == 409  # sold out only just now: not a shortage yet
    await asyncio.sleep(0.6)  # every pixel-8a has been leased for longer than SOLD_OUT_MIN_MS
    for client in asking[1:]:  # only the renter who could pay and has paid before is unmet
        assert (await client.post("/v1/leases", json={"model": "pixel-8a", "max_minutes": 1})).status_code == 409

    async with gw.db.read() as tx:
        rows = await tx.demand_rows(first_period, gw.clock() // gw.ledger.period_ms)
    renters: dict[tuple[str, str], set[str]] = {}
    for row in rows:
        renters.setdefault((row["demand_class"], row["kind"]), set()).add(row["renter"])
    assert {key: len(names) for key, names in renters.items()} == {("pixel-8a", "served"): 2,
                                                                   ("pixel-8a", "unmet"): 1}

    failed_on = failed["device_pub"]
    failed_period = failed["ended_ms"] // gw.ledger.period_ms
    await until(lambda: _committed(gw, failed_period), within=8)
    entries = {e.device_pub: e for e in map(AvailableEntry.parse,
                                            (await served.get(f"/v1/ledger/periods/{failed_period}/available")).json())}
    assert entries[failed_on].leases >= 1 and entries[failed_on].failures == 1


async def test_made_up_models_are_rate_limited_and_never_reach_the_headers(env: Env) -> None:
    """INC-PB-7: lease requests of one account are rate-limited (RATE_LIMITED past the burst), and a model no phone on
    the network attests never becomes a demand class, so one funded account cannot grow every header of the demand
    window with made-up models."""
    await env.add_host(0, [phone(0)])
    await env.admitted(1)
    gw = env.gw
    client = await renter(env, paid=True)
    period = gw.clock() // gw.ledger.period_ms
    answers = [(await client.post("/v1/leases", json={"model": f"made-up-{i}", "max_minutes": 1})).status_code
               for i in range(40)]
    assert answers[:lease_module.CREATE_BURST] == [409] * lease_module.CREATE_BURST and set(answers) == {409, 429}
    async with gw.db.read() as tx:
        assert await tx.demand_rows(period, gw.clock() // gw.ledger.period_ms) == []
    await until(lambda: _committed(gw, period), within=8)
    pf = PeriodFile.model_validate((await client.get(f"/v1/ledger/periods/{period}")).json())
    assert not [cls for cls in [*pf.header.demand, *pf.header.demand_window] if cls.startswith("made-up")]
