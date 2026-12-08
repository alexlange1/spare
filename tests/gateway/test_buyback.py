"""Buybacks on the fake chain: end to end through closed periods, and the no-double-burn reconciliation."""

from __future__ import annotations

import asyncio
from fractions import Fraction
from pathlib import Path
from typing import Any

from spare.chain.adapter import ChainUnavailable, TxResult
from spare.chain.fake import FakeChain
from spare.chain.keys import KeyBundle, dev_bundle
from spare.gateway.buyback import META_LAST_PERIOD, BuybackService
from spare.gateway.db import Database
from spare.gateway.keys import load_keys
from spare.ledger.period import PeriodBuilder
from spare.protocol.common import RAO_PER_TAO, ZERO_HASH
from spare.protocol.ledger import AllocMode, LeafKind, LedgerLeaf, PeriodFile, Rail

from .env import DEV, OWNER_URI, EnvFactory, make_settings, phone, until

HEX = "ab" * 32


async def test_buyback_burns_fake_revenue_on_dev_networks(make_env: EnvFactory) -> None:
    env = await make_env()
    await env.chain.set_tao_usd(1_000)  # $0.001 per TAO, so a second of renting buys a visible burn
    await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"max_minutes": 1})).json()["lease_id"]
    await asyncio.sleep(0.8)
    leaf = (await client.delete(f"/v1/leases/{lid}")).json()["leaf"]
    assert leaf["amount_uusd"] > 0
    buyback_coldkey = env.gw.keys.buyback_coldkey

    async def burns() -> list[Any]:
        head = await env.chain.current_block()
        return [e for e in await env.chain.buyback_events(env.netuid, 0, head)
                if e.kind == "stake_burn" and e.signer_coldkey == buyback_coldkey]

    async def revenue_burned() -> bool:
        async with env.gw.db.read() as tx:
            row = await tx.one("SELECT * FROM buyback_runs WHERE status='done' AND first_period <= ? "
                               "AND last_period >= ?", (leaf["period"], leaf["period"]))
        return row is not None

    await until(revenue_burned, within=12)
    async with env.gw.db.read() as tx:
        run = await tx.one("SELECT * FROM buyback_runs WHERE status='done' AND last_period >= ?", (leaf["period"],))
    events = await burns()
    assert len(events) == 1
    burn = events[0]
    assert burn.hotkey == env.owner.hotkey_ss58 and (burn.block, burn.extrinsic_index) == (run["block"],
                                                                                            run["extrinsic_index"])
    assert run["amount_uusd"] == int(Fraction(4, 5) * leaf["amount_uusd"])  # beta(fake) = 0.8
    assert burn.amount_rao == run["amount_uusd"] * RAO_PER_TAO // 1_000 == run["amount_rao"]
    # The burn is listed in the header of the period it was recorded in.
    async with env.gw.db.read() as tx:
        recorded = await tx.scalar("SELECT period FROM buybacks WHERE block=?", (burn.block,))
    pf = await until(lambda: _period(client, recorded), within=8)
    assert [(b.block, b.extrinsic_index, b.amount_rao) for b in pf.header.buybacks] == [
        (burn.block, burn.extrinsic_index, burn.amount_rao)]


async def _period(client: Any, period: int) -> PeriodFile | None:
    response = await client.get(f"/v1/ledger/periods/{period}")
    return PeriodFile.model_validate(response.json()) if response.status_code == 200 else None


class LossyChain:
    """A FakeChain whose stake_burn lands on chain but whose answer is lost (``ChainUnavailable``)."""

    def __init__(self, inner: FakeChain) -> None:
        self.inner = inner
        self.lose = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    async def stake_burn(self, netuid: int, amount_rao: int, signer: KeyBundle, **kw: Any) -> TxResult:
        result = await self.inner.stake_burn(netuid, amount_rao, signer, **kw)
        if self.lose:
            raise ChainUnavailable("connection reset after submission")
        return result


def card_leaf(period: int, period_ms: int, miner: str) -> LedgerLeaf:
    start = period * period_ms
    billed = period_ms - 1
    price = 60_000_000
    return LedgerLeaf(kind=LeafKind.LEASE, lease_id="ls_" + "1" * 24, period=period, miner_hotkey=miner,
                      device_pub=HEX, renter=HEX, rail=Rail.CARD, payment_ref=HEX, price_uusd_per_min=price,
                      billed_ms=billed, amount_uusd=billed * price // 60_000, demand_class="pixel-8a",
                      start_ms=start, end_ms=start + billed, receipts_root=HEX, receipt_count=0, gateway_nonce=HEX,
                      alloc=AllocMode.FILTER, candidate_count=0, candidates_root=HEX)


async def test_buyback_skips_without_price_and_never_burns_twice(tmp_path: Path) -> None:
    chain = FakeChain()  # instant seal
    owner = dev_bundle(OWNER_URI, OWNER_URI, DEV)
    await chain.fund(owner.coldkey_ss58, 2_000 * RAO_PER_TAO)
    netuid = await chain.ensure_subnet(owner)
    settings = make_settings(tmp_path / "data", 1)
    keys = load_keys(settings)
    await chain.fund(keys.buyback_coldkey, 100 * RAO_PER_TAO)
    db = Database(tmp_path / "buyback.sqlite3")
    await db.open()
    period_ms = settings.timing.ledger_period_ms
    first = 1_000
    builder = PeriodBuilder(netuid=netuid, period_ms=period_ms, signer=keys.signer)
    prev = ZERO_HASH
    async with db.transaction() as tx:
        for period in (first, first + 1):
            pf = builder.build(period, [card_leaf(period, period_ms, owner.hotkey_ss58)], prev)
            await tx.put_period(period, pf.header_hash, pf.model_dump_json(), 0)
            prev = pf.header_hash
    lossy = LossyChain(chain)
    service = BuybackService(settings, db, lossy, keys, lambda: 0, first_period=lambda: first)  # type: ignore[arg-type]

    await service.step(first + 1)  # no TAO/USD price on chain: skipped, nothing recorded
    async with db.read() as tx:
        assert await tx.scalar("SELECT COUNT(*) FROM buyback_runs") == 0
        assert await tx.get_meta(META_LAST_PERIOD) is None
    await chain.set_tao_usd(500_000_000)
    lossy.lose = True
    await service.step(first + 1)  # the burn lands but the answer is lost
    async with db.read() as tx:
        run = await tx.one("SELECT * FROM buyback_runs")
    assert run["status"] == "pending"
    revenue = 2 * card_leaf(first, period_ms, owner.hotkey_ss58).amount_uusd
    assert run["amount_uusd"] == int(Fraction(4, 5) * revenue) and run["amount_rao"] == run["amount_uusd"] * 2
    lossy.lose = False
    await service.step(first + 1)  # reconciles from chain events instead of burning again
    await service.step(first + 2)  # nothing due
    events = await chain.buyback_events(netuid, 0, await chain.current_block())
    assert len([e for e in events if e.kind == "stake_burn"]) == 1
    async with db.read() as tx:
        run = await tx.one("SELECT * FROM buyback_runs")
        assert run["status"] == "done" and (run["block"], run["extrinsic_index"]) == (events[0].block,
                                                                                       events[0].extrinsic_index)
        assert await tx.get_meta(META_LAST_PERIOD) == str(first + 1)
        assert await tx.scalar("SELECT COUNT(*) FROM buybacks") == 1
    await db.close()
