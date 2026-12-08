"""Restart recovery: a new gateway instance on the same database and chain."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from spare.chain.fake import FakeChain
from spare.config import FINNEY_GENESIS, NetworkMismatch
from spare.gateway.app import DB_FILE, create_app
from spare.ledger.period import verify_period_file
from spare.protocol.common import ZERO_HASH
from spare.protocol.ledger import AvailableEntry, PeriodFile, parse_commitment_payload
from spare.protocol.renter import LeaseClosed
from spare.protocol.status import PeriodVerdict

from .env import EnvFactory, free_port, make_settings, phone, until


async def test_quick_restart_keeps_accounts_leases_and_the_ledger(make_env: EnvFactory) -> None:
    env = await make_env(settings_kwargs={"timing": {"lease_reconnect_grace_s": 6.0}})
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    key, client = await env.renter()
    first_period = env.gw.ledger.first_period
    lid = (await client.post("/v1/leases", json={"max_minutes": 2})).json()["lease_id"]
    await asyncio.sleep(0.6)
    await env.restart_gateway()
    assert env.gw.ledger.first_period == first_period
    await until(lambda: not host.connected)
    welcome = await host.connect()  # within the grace: the lease survives the restart
    assert welcome.open_leases == [lid]
    await env.admitted(1)
    same_key = env.client(key)
    assert (await same_key.get("/v1/balance")).json()["reserved_uusd"] == 60_000
    await until(lambda: env.gw.leases.is_active(lid) and env.gw.leases._live[lid].lost_since_ms is None)  # noqa: SLF001
    ok = await same_key.post(f"/v1/leases/{lid}/actions", json={"action": "list_apps"})
    assert ok.status_code == 200, ok.text
    await asyncio.sleep(0.4)
    closed = LeaseClosed.model_validate((await same_key.delete(f"/v1/leases/{lid}")).json())
    assert closed.lease.end_reason.value == "released" and closed.leaf is not None
    seqs = [r.body.seq for r in closed.receipts]
    assert seqs == list(range(len(seqs))) and len(seqs) >= 3
    balance = (await same_key.get("/v1/balance")).json()
    assert balance == {"balance_uusd": 10_000_000 - closed.leaf.amount_uusd, "reserved_uusd": 0,
                       "available_uusd": 10_000_000 - closed.leaf.amount_uusd,
                       "daily_spend_cap_uusd": 200_000_000}


async def test_long_outage_ends_leases_and_closes_missed_periods_in_order(make_env: EnvFactory) -> None:
    env = await make_env()
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"max_minutes": 2})).json()["lease_id"]
    await asyncio.sleep(0.6)
    period_ms = env.gw.ledger.period_ms
    await env.stop_gateway()
    down_at = env.chain._blocks[-1].timestamp_ms  # noqa: SLF001
    await asyncio.sleep(5.5)  # longer than the reconnect grace and than two ledger periods
    await env.start_gateway()
    gw = env.gw
    same_key = env.client(key)
    closed: LeaseClosed = await until(lambda: _closed(same_key, lid), within=5)
    assert closed.lease.end_reason.value == "gateway_shutdown"  # the outage was the gateway's: no failure (J.4)
    assert closed.leaf is not None and closed.leaf.billed_ms <= closed.receipts[-1].body.served_ms
    await until(lambda: gw.ledger.min_open_ms() > closed.leaf.period * period_ms, within=5)  # type: ignore[union-attr]
    entries = (await same_key.get(f"/v1/ledger/periods/{closed.leaf.period}/available")).json()
    assert [e for e in map(AvailableEntry.parse, entries) if e.failures] == []
    # Every period missed during the outage gets a header, chained oldest first. The newest closed period is
    # committed and its prev chain covers the missed ones, which are not committed one by one.
    last_missed = gw.clock() // period_ms - 1
    await until(lambda: _committed_through(gw, last_missed), within=10)
    history = await env.chain.commitment_history(env.netuid, gw.keys.owner_hotkey, 0, await env.chain.current_block())
    committed = sorted((parse_commitment_payload(c.data)[0], c.block) for c in history)
    blocks = [b for _, b in committed]
    assert blocks == sorted(blocks) and len(set(blocks)) == len(blocks)
    block_of = dict(committed)
    prev, covered = ZERO_HASH, []
    for period in range(gw.ledger.first_period, last_missed + 1):
        pf = PeriodFile.model_validate((await client.get(f"/v1/ledger/periods/{period}")).json())
        verdict, _check = verify_period_file(pf, gw.keys.gateway_key, prev)
        assert verdict is PeriodVerdict.GOOD
        prev = pf.header_hash
        if period in block_of:
            assert pf.commit_block == block_of[period]
        else:  # covered by the next commitment's prev chain
            assert pf.commit_block == block_of[min(p for p in block_of if p > period)]
            covered.append(period)
    assert covered
    assert any(p * period_ms > down_at for p in range(gw.ledger.first_period, last_missed + 1))  # started while down
    await host.drop()


async def _closed(client: object, lease_id: str) -> LeaseClosed | None:
    body = (await client.get(f"/v1/leases/{lease_id}")).json()  # type: ignore[attr-defined]
    return LeaseClosed.model_validate(body) if "leaf" in body else None


async def _committed_through(gw: object, period: int) -> bool:
    async with gw.db.read() as tx:  # type: ignore[attr-defined]
        pending = await tx.uncommitted_periods()
        latest = await tx.latest_period()
    return latest is not None and latest >= period and not pending


async def test_a_dev_gateway_refuses_a_public_chain(tmp_path: Path) -> None:
    """SEC-4: a gateway labelled mock (fake rail, dev keys, relaxed attestation rules) refuses to start on a chain
    whose genesis is Finney's, before it opens its database."""

    class FinneyNode(FakeChain):
        async def genesis_hash(self) -> str:
            return FINNEY_GENESIS

    chain = FinneyNode()
    await chain.connect()
    settings = make_settings(tmp_path / "data", free_port())
    app = create_app(settings, chain, manage_chain=False)
    with pytest.raises(NetworkMismatch, match="dev network"):
        async with app.router.lifespan_context(app):
            pass
    assert not (settings.state_dir("gateway") / DB_FILE).exists()
    await chain.close()
