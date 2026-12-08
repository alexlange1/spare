"""Ledger periods: close, sign, chain, commit on the fake chain, and serve everything validators recompute."""

from __future__ import annotations

import asyncio

from spare.crypto.merkle import sorted_ascii_root
from spare.ledger.leaves import available_root
from spare.ledger.period import verify_period_file
from spare.ledger.receipts import verify_receipts
from spare.protocol.common import ZERO_HASH
from spare.protocol.ledger import PeriodFile, commitment_payload, parse_commitment_payload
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
    # The second renter wants a model nobody offers: unmet demand in some period.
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
    assert pf.header.demand["pixel-8a"].served_renters == 1

    receipts = [Receipt.model_validate(r) for r in
                (await client.get(f"/v1/ledger/periods/{period}/leaves/{index}/receipts")).json()]
    assert receipts == closed.receipts
    spki = gw.registry.get(closed.leaf.device_pub).identity_spki_der
    assert verify_receipts(receipts, spki, pf.leaves[index], 500, 500).ok
    candidates = (await client.get(f"/v1/ledger/periods/{period}/leaves/{index}/candidates")).json()
    assert candidates == sorted(candidates) and len(candidates) == 2
    assert sorted_ascii_root(candidates) == pf.leaves[index].candidates_root
    available = (await client.get(f"/v1/ledger/periods/{period}/available")).json()
    assert available_root(available) == pf.header.available_root and len(available) == pf.header.available_count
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

    # Unmet demand counts in the period of the request; the window sums distinct renters.
    window = {}
    for p in range(gw.ledger.first_period, head.period + 1):
        file = PeriodFile.model_validate((await client.get(f"/v1/ledger/periods/{p}")).json())
        for cls, stat in file.header.demand.items():
            window[cls] = window.get(cls, 0) + stat.unmet_renters
    assert window.get("pixel-10") == 1
    last = PeriodFile.model_validate((await client.get(f"/v1/ledger/periods/{head.period}")).json())
    assert last.header.demand_window["pixel-10"].unmet_renters == 1
    assert last.header.demand_window["pixel-8a"].served_renters == 1
    assert host.sessions == {}


async def _committed(gw: object, period: int) -> bool:
    head = await gw.ledger.head()  # type: ignore[attr-defined]
    if head is None or head.period < period:
        return False
    async with gw.db.read() as tx:  # type: ignore[attr-defined]
        row = await tx.commitment(period)
    return row is not None and row["status"] == "committed"
