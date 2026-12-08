"""The ledger writer on its own: availability measured tick by tick, and commitments after an outage."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from spare.chain.adapter import TxResult
from spare.chain.fake import FakeChain
from spare.chain.keys import KeyBundle, dev_bundle
from spare.gateway.db import Database
from spare.gateway.keys import load_keys
from spare.gateway.ledger_writer import BUILD_FAILURES, MAX_DEMAND_CLASSES, LedgerWriter
from spare.gateway.rails.gamma import META_SPENT_CUM, UNITS_PER_UUSD
from spare.ledger.errors import PeriodBuildError
from spare.protocol.common import RAO_PER_TAO
from spare.protocol.ledger import AvailableEntry, parse_commitment_payload

from .env import DEV, OWNER_URI, make_settings

PERIOD_MS = 10_000  # ten-second periods: one-second ledger ticks, crediting at most two seconds each
GRACE_MS = 500
P = 180_000_000  # a period of the test clock
A, B = "aa" * 32, "bb" * 32


@dataclass
class Admitted:
    """Stands in for the registry: the phones admitted right now."""

    pubs: list[str] = field(default_factory=list)

    def available_set(self) -> list[str]:
        return sorted(self.pubs)


class Clock:
    def __init__(self, now: int) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


class CountingChain:
    """A FakeChain that counts commitment extrinsics."""

    def __init__(self, inner: FakeChain) -> None:
        self.inner = inner
        self.submitted: list[TxResult] = []

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    async def commit(self, netuid: int, data: str, signer: KeyBundle) -> TxResult:
        result = await self.inner.commit(netuid, data, signer)
        self.submitted.append(result)
        return result


@dataclass
class Harness:
    writer: LedgerWriter
    db: Database
    clock: Clock
    admitted: Admitted
    chain: CountingChain
    netuid: int

    def restart(self) -> LedgerWriter:
        """A new writer on the same database (a gateway restart)."""
        self.writer = _writer(self.writer._settings, self.db, self.chain, self.admitted, self.clock)  # noqa: SLF001
        return self.writer

    async def tick_until(self, end_ms: int, step_ms: int = 250) -> None:
        while self.clock.now < end_ms:
            self.clock.now = min(end_ms, self.clock.now + step_ms)
            await self.writer.account()

    async def entries(self, period: int) -> dict[str, AvailableEntry]:
        served = await self.writer.available(period)
        assert served is not None, f"period {period} is not closed"
        return {e.device_pub: e for e in map(AvailableEntry.parse, served)}


def _writer(settings: Any, db: Database, chain: Any, admitted: Admitted, clock: Clock) -> LedgerWriter:
    return LedgerWriter(settings, db, chain, load_keys(settings), admitted, clock, asyncio.Lock())  # type: ignore[arg-type]


HarnessFactory = Callable[[int], Awaitable[Harness]]


@pytest.fixture
async def harness(tmp_path: Path) -> AsyncIterator[HarnessFactory]:
    """``await harness(start_ms)``: a started writer whose clock reads ``start_ms`` (its first tick is done)."""
    dbs: list[Database] = []

    async def build(start_ms: int) -> Harness:
        fake = FakeChain()  # instant seal
        owner = dev_bundle(OWNER_URI, OWNER_URI, DEV)
        await fake.fund(owner.coldkey_ss58, 2_000 * RAO_PER_TAO)
        netuid = await fake.ensure_subnet(owner)
        settings = make_settings(tmp_path / "data", 1, timing={"ledger_period_s": PERIOD_MS / 1000,
                                                               "ledger_grace_s": GRACE_MS / 1000})
        db = Database(tmp_path / "gateway.sqlite3")
        await db.open()
        dbs.append(db)
        clock, admitted, chain = Clock(start_ms), Admitted(), CountingChain(fake)
        writer = _writer(settings, db, chain, admitted, clock)
        await writer.start()
        await writer.account()  # the first tick: nothing to credit yet
        return Harness(writer, db, clock, admitted, chain, netuid)

    yield build
    for db in dbs:
        await db.close()


async def test_admitted_time_is_measured_tick_by_tick(harness: HarnessFactory) -> None:
    """ECO-2: a phone that leaves two seconds into the period is credited about two seconds of it, not the whole
    period for being there at its start."""
    h = await harness(P * PERIOD_MS - 250)
    h.admitted.pubs = [A, B]
    await h.tick_until(P * PERIOD_MS + 2_000)
    h.admitted.pubs = [A]
    await h.tick_until((P + 1) * PERIOD_MS + GRACE_MS)
    assert await h.writer.close_due() == [P - 1, P]
    pf = await h.writer.period_file(P)
    assert pf is not None and pf.header.up_ms == PERIOD_MS
    assert await h.entries(P) == {A: AvailableEntry(A, PERIOD_MS), B: AvailableEntry(B, 2_000)}
    assert pf.header.available_count == 2


async def test_downtime_and_restarts_are_never_credited(harness: HarnessFactory) -> None:
    h = await harness(P * PERIOD_MS)
    h.admitted.pubs = [A]
    await h.tick_until(P * PERIOD_MS + 500)
    h.clock.now = P * PERIOD_MS + 6_000  # the loop stalled for 5.5 s: one tick credits two seconds at most
    await h.writer.account()
    await h.tick_until(P * PERIOD_MS + 7_000)
    h.restart()  # down from 7 s to 8 s; the counts so far are persisted
    h.clock.now = P * PERIOD_MS + 8_000
    await h.writer.start()
    await h.writer.account()  # the first tick after a start credits nothing
    await h.tick_until((P + 1) * PERIOD_MS + GRACE_MS)
    await h.writer.close_due()
    pf = await h.writer.period_file(P)
    up = 500 + 2_000 + 1_000 + 2_000  # 0-0.5 s, 4-6 s, 6-7 s, 8-10 s
    assert pf is not None and pf.header.up_ms == up
    assert await h.entries(P) == {A: AvailableEntry(A, up)}


async def test_a_clock_that_steps_back_credits_nothing_twice(harness: HarnessFactory) -> None:
    h = await harness(P * PERIOD_MS)
    h.admitted.pubs = [A]
    await h.tick_until(P * PERIOD_MS + 3_000)
    h.clock.now = P * PERIOD_MS + 1_000  # an NTP step back by two seconds
    await h.tick_until(P * PERIOD_MS + 3_250)
    async with h.db.read() as tx:
        assert await tx.up_time(P) == 3_250
        assert await tx.device_periods(P) == [(A, 3_250, 0, 0)]


async def test_one_commitment_covers_the_backlog_after_an_outage(harness: HarnessFactory) -> None:
    """ROB-14: after an outage the newest closed period is committed and its prev chain covers the 39 before it;
    committing all 40 one by one would exhaust the hotkey's 3100 bytes of commitment space per tempo."""
    h = await harness(P * PERIOD_MS)
    h.clock.now = (P + 40) * PERIOD_MS + GRACE_MS
    closed = await h.writer.close_due()
    assert closed == list(range(P, P + 40))
    assert await h.writer.commit_pending() == 40
    assert len(h.chain.submitted) == 1 and h.chain.submitted[0].success
    async with h.db.read() as tx:
        assert await tx.uncommitted_periods() == []
        statuses = {(await tx.commitment(p))["status"] for p in closed[:-1]}
    assert statuses == {"covered"}
    head = await h.chain.current_block()
    (only,) = await h.chain.commitment_history(h.netuid, h.writer._keys.owner.hotkey_ss58, 0, head)  # noqa: SLF001
    assert parse_commitment_payload(only.data) == (P + 39, (await h.writer.head()).header_hash)  # type: ignore[union-attr]
    first = await h.writer.period_file(P)
    assert first is not None and first.commit_block == only.block  # the commitment that covers it
    assert await h.writer.commit_pending() == 0 and len(h.chain.submitted) == 1


async def test_space_limit_waits_for_the_next_tempo(harness: HarnessFactory) -> None:
    """ROB-14: a refused commitment is not resubmitted every few seconds; after SpaceLimitExceeded not before the
    hotkey's commitment space is renewed at the next tempo."""
    h = await harness(P * PERIOD_MS)
    await h.chain.sudo_set(h.netuid, "commitments_max_space", 100)  # one commitment per tempo
    h.clock.now = (P + 1) * PERIOD_MS + GRACE_MS
    await h.writer.close_due()
    assert await h.writer.commit_pending() == 1
    h.clock.now += PERIOD_MS
    await h.writer.close_due()
    await h.chain.mine(1)
    assert await h.writer.commit_pending() == 0
    assert [r.message for r in h.chain.submitted] == ["Success", "SpaceLimitExceeded"]
    h.clock.now += 120_000  # far past the doubling delay: the tempo has not turned yet
    await h.chain.mine(3)
    assert await h.writer.commit_pending() == 0 and len(h.chain.submitted) == 2
    tempo = (await h.chain.metagraph(h.netuid)).tempo
    await h.chain.mine(tempo)
    assert await h.writer.commit_pending() == 1
    assert [r.message for r in h.chain.submitted] == ["Success", "SpaceLimitExceeded", "Success"]


async def test_a_commitment_a_reorg_dropped_is_committed_again(harness: HarnessFactory) -> None:
    """ROB-19: a commitment counts from its inclusion, but is checked again once its block is final; one a reorg
    dropped (here reported as included, never on the final chain) is committed again, with the period it covered."""
    h = await harness(P * PERIOD_MS)
    real_commit = h.chain.commit

    async def included_then_dropped(netuid: int, data: str, signer: KeyBundle) -> TxResult:
        result = TxResult(True, await h.chain.current_block() + 1, 1, "Success")
        h.chain.submitted.append(result)
        return result

    h.chain.commit = included_then_dropped  # type: ignore[method-assign]
    h.clock.now = (P + 2) * PERIOD_MS + GRACE_MS
    await h.writer.close_due()
    assert await h.writer.commit_pending() == 2
    h.chain.commit = real_commit  # type: ignore[method-assign]
    assert await h.writer.confirm_final() is None  # not final yet: nothing to say
    await h.chain.mine(5)
    assert await h.writer.confirm_final() is False
    async with h.db.read() as tx:
        assert [period for period, _ in await tx.uncommitted_periods()] == [P, P + 1]
    assert (await h.writer.head()).committed is False  # type: ignore[union-attr]
    assert await h.writer.commit_pending() == 2 and len(h.chain.submitted) == 2
    await h.chain.mine(5)
    assert await h.writer.confirm_final() is True
    assert await h.writer.confirm_final() is None  # final once and for all: not read again
    owner = h.writer._keys.owner.hotkey_ss58  # noqa: SLF001
    (only,) = await h.chain.commitment_history(h.netuid, owner, 0, await h.chain.current_block())
    assert parse_commitment_payload(only.data) == (P + 1, (await h.writer.head()).header_hash)  # type: ignore[union-attr]


async def test_a_header_carries_at_most_max_demand_classes(harness: HarnessFactory) -> None:
    """INC-PB-7: whatever the demand table holds, a header's demand and its demand_window carry at most
    MAX_DEMAND_CLASSES classes each, chosen deterministically: the most distinct renters first, then by name."""
    h = await harness(P * PERIOD_MS)
    async with h.db.transaction() as tx:
        for i in range(1_000):
            await tx.add_demand(P, f"class-{i:04d}", f"renter-{i}", "unmet")
        for n in range(3):  # three renters: kept although its name sorts last
            await tx.add_demand(P, "zz-popular", f"renter-{n}", "served")
        for n in range(5):  # an earlier period of the window: in demand_window only
            await tx.add_demand(P - 1, "yy-earlier", f"renter-{n}", "unmet")
    h.clock.now = (P + 1) * PERIOD_MS + GRACE_MS
    assert await h.writer.close_due() == [P]
    pf = await h.writer.period_file(P)
    assert pf is not None
    names = [f"class-{i:04d}" for i in range(MAX_DEMAND_CLASSES)]
    assert list(pf.header.demand) == sorted([*names[:MAX_DEMAND_CLASSES - 1], "zz-popular"])
    assert list(pf.header.demand_window) == sorted([*names[:MAX_DEMAND_CLASSES - 2], "yy-earlier", "zz-popular"])
    assert pf.header.demand_window["yy-earlier"].unmet_renters == 5
    assert pf.header.demand["zz-popular"].served_renters == 3


async def test_a_period_that_cannot_be_built_raises_an_alert(harness: HarnessFactory) -> None:
    """ECO-9: a value canonical JSON cannot encode never escapes as an unhandled error. The period is not closed (it
    is retried every tick), and every attempt counts in spare_gateway_period_build_failures_total; with the spend
    in uusd the gamma reading itself cannot get there."""
    h = await harness(P * PERIOD_MS)
    async with h.db.transaction() as tx:
        await tx.set_meta(META_SPENT_CUM, str(2**53))
    h.clock.now = (P + 1) * PERIOD_MS + GRACE_MS
    before = BUILD_FAILURES.value()
    with pytest.raises(PeriodBuildError):
        await h.writer.close_due()
    assert BUILD_FAILURES.value() == before + 1 and await h.writer.period_file(P) is None
    async with h.db.transaction() as tx:
        await tx.set_meta(META_SPENT_CUM, str(10**16 // UNITS_PER_UUSD))  # $10M of gamma, in uusd
    assert await h.writer.close_due() == [P]
    pf = await h.writer.period_file(P)
    assert pf is not None and pf.header.gamma_spent_cum_uusd == 10**13
