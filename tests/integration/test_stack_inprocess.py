"""End to end: gateway, three miner hosts with SimPhones and two validators on one FakeChain, in one process.

One scenario walks the whole system (it shares state on purpose, building up a realistic history):

1. bootstrap (``scripts.bootstrap``), gateway, validators, then miner 1 and, once its device set is on chain,
   miners 2 and 3 (so miner 1 is the keeper of the cloned phone);
2. admission: the gateway admits the six good phones, refuses the clone (duplicate) and the untrusted root;
3. identical hidden jobs on both validators: honest phones pass, the unreliable phone fails;
4. renters: a REST rental with screenshots, a tap and typing, and an MCP rental through the official client;
5. ledger: period files verify and are GOOD, the validators' own hidden-job leaves match;
6. scoring: both validators compute the same weights; honest miners earn usage and availability; the clone is
   DUPLICATE, the untrusted phone UNTRUSTED_ROOT, the unreliable miner gated; weights land on chain;
7. a gateway outage across two commit deadlines: exactly those two periods are LATE_COMMIT/MISSING_COMMIT, the
   others stay GOOD, and the outage costs no availability (the time the gateway was down adds no up time, so every
   miner keeps nearly its whole admitted share of a window that covers the outage);
8. a restarted miner keeps its device_pubs and is admitted again.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import io
import time
from collections.abc import AsyncIterator, Sequence
from pathlib import Path

import httpx
import httpx2
import pytest
from mcp.client import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.types import CallToolResult, ImageContent, TextContent
from PIL import Image

from spare.ledger.period import verify_period_file
from spare.ledger.receipts import verify_receipts
from spare.miner.host import MinerHost
from spare.protocol.ledger import PeriodFile
from spare.protocol.renter import LeaseClosed
from spare.protocol.status import PeriodVerdict, RejectReason
from spare.scoring.inputs import MinerBreakdown
from spare.validator.runner import Round
from spare.validator.store import JobOutcome, LeafStatus

from .stack import MINER_NAMES, RunningValidator, Stack, build_stack, until

BAD_PERIOD = frozenset({PeriodVerdict.LATE_COMMIT.value, PeriodVerdict.MISSING_COMMIT.value})


@pytest.fixture
async def stack(tmp_path: Path) -> AsyncIterator[Stack]:
    built = await build_stack(tmp_path)
    try:
        yield built
    finally:
        await built.close()


def pubs(host: MinerHost) -> list[str]:
    """The host's device_pubs in phone-spec order."""
    out = [phone.device_pub for phone in host.fleet.phones]
    assert all(out), "every phone enrolls"
    return [p for p in out if p is not None]


def now_ms() -> int:
    return int(time.time() * 1000)


# ---------------------------------------------------------------------------------------------- phases


async def start_miners(stack: Stack) -> dict[str, list[str]]:
    netuid = stack.ids.netuid
    first = await stack.start_miner("miner-1")
    await until(lambda: stack.chain.get_commitment(netuid, stack.ids.miners["miner-1"]), within=20,
                what="miner 1 device-set commitment")
    for name in MINER_NAMES[1:]:
        await stack.start_miner(name)
    devices = {"miner-1": pubs(first)}
    for name in MINER_NAMES[1:]:
        host = stack.miners[name]
        await until(lambda h=host: all(p.device_pub for p in h.fleet.phones), within=20, what=f"{name} enrolled")
        devices[name] = pubs(host)
    return devices


async def check_admission(stack: Stack, devices: dict[str, list[str]]) -> None:
    good = {*devices["miner-1"], *devices["miner-2"][:2], devices["miner-3"][1]}
    registry = stack.gateway.gw.registry
    await until(lambda: {d.device_pub for d in registry.online()} == good, within=30, what="gateway admission")
    clone, untrusted = registry.get(devices["miner-2"][2]), registry.get(devices["miner-3"][0])
    assert clone is not None and not clone.admitted and RejectReason.DUPLICATE.value in clone.reasons
    assert untrusted is not None and not untrusted.admitted

    async def verified(v: RunningValidator) -> bool:
        rows = await v.service.store.verdicts()
        return len({r.device_pub for r in rows}) == 8

    for validator in stack.validators:
        await until(lambda v=validator: verified(v), within=30, what="validator bundle verdicts")
        rows = {r.device_pub: r for r in await validator.service.store.verdicts()}
        assert not rows[devices["miner-3"][0]].ok
        assert RejectReason.UNTRUSTED_ROOT.value in rows[devices["miner-3"][0]].reasons
        assert all(rows[p].ok for p in good | {devices["miner-2"][2]})  # the clone's bundle itself is valid


async def run_hidden_jobs(stack: Stack, devices: dict[str, list[str]]) -> None:
    """Every validator tests every offered phone once; outcomes must be identical across validators."""
    unreliable = devices["miner-3"][1]
    for validator in stack.validators:
        jobs = validator.service.hidden_jobs
        assert await jobs.ensure_account()
        candidates = await until(lambda v=validator: _six(v), within=20, what="hidden-job candidates")
        rows = await asyncio.gather(*(jobs.run_job(pub, verdict) for pub, verdict in candidates))
        outcomes = {row.device_pub: row.outcome for row in rows if row is not None}
        assert len(outcomes) == 6, outcomes
        assert outcomes.pop(unreliable) is JobOutcome.FAILED
        assert set(outcomes.values()) == {JobOutcome.PASSED}


async def _six(validator: RunningValidator) -> list | None:
    """The six admitted phones, once this validator also holds their announcements (from the probe links)."""
    service = validator.service
    candidates = await service.hidden_jobs.candidates()
    if len(candidates) != 6:
        return None
    specs = [await service.store.device_spec_json(pub, verdict.miner_hotkey) for pub, verdict in candidates]
    return candidates if all(specs) else None


async def rest_rental(stack: Stack, device_pub: str, shots_dir: Path) -> LeaseClosed:
    anon = stack.client()
    created = (await anon.post("/v1/accounts")).json()
    renter = stack.client(created["api_key"])
    topup = await renter.post("/v1/topups", json={"rail": "fake", "amount_uusd": 5_000_000})
    assert topup.status_code == 200 and topup.json()["status"] == "credited", topup.text
    offers = (await renter.get("/v1/devices")).json()
    assert device_pub in {o["device_pub"] for o in offers}
    lease = (await renter.post("/v1/leases", json={"device_pub": device_pub, "max_minutes": 2})).json()
    lid = lease["lease_id"]
    await until(lambda: _status(renter, lid, "active"), within=15, what="REST lease active")
    for n in range(2):
        shot = await renter.get(f"/v1/leases/{lid}/screenshot")
        assert shot.status_code == 200 and shot.headers["content-type"] == "image/jpeg"
        assert Image.open(io.BytesIO(shot.content)).format == "JPEG"
        (shots_dir / f"rest-{n}.jpg").write_bytes(shot.content)
    tapped = await renter.post(f"/v1/leases/{lid}/actions", json={"action": "tap", "x": 540, "y": 1200})
    assert tapped.status_code == 200 and tapped.json()["ok"], tapped.text
    typed = await renter.post(f"/v1/leases/{lid}/actions",
                              json={"action": "type_text", "text": "hello spare", "submit": False})
    assert typed.status_code == 200 and typed.json()["ok"], typed.text
    await asyncio.sleep(1.2)  # a few receipts
    closed = LeaseClosed.model_validate((await renter.delete(f"/v1/leases/{lid}")).json())
    assert closed.lease.end_reason is not None and closed.lease.end_reason.value == "released"
    assert closed.leaf is not None and closed.leaf.amount_uusd > 0 and len(closed.receipts) >= 3
    spki = stack.gateway.gw.registry.get(device_pub).identity_spki_der  # type: ignore[union-attr]
    timing = stack.gateway.settings.timing
    assert verify_receipts(closed.receipts, spki, closed.leaf, int(timing.receipt_interval_s * 1000),
                           timing.clock_skew_tolerance_ms).ok
    balance = (await renter.get("/v1/balance")).json()
    assert balance["balance_uusd"] == 5_000_000 - closed.leaf.amount_uusd and balance["reserved_uusd"] == 0
    return closed


async def _status(client: httpx.AsyncClient, lid: str, status: str) -> bool:
    body = (await client.get(f"/v1/leases/{lid}")).json()
    return body.get("status") == status


def _text(result: CallToolResult) -> str:
    return "\n".join(block.text for block in result.content if isinstance(block, TextContent))


async def _call(client: Client, name: str, **arguments: object) -> CallToolResult:
    result = await client.call_tool(name, arguments)
    assert not result.is_error, _text(result)
    return result


async def mcp_rental(stack: Stack, device_pub: str) -> LeaseClosed:
    created = (await stack.client().post("/v1/accounts")).json()
    key = created["api_key"]
    await stack.client(key).post("/v1/topups", json={"rail": "fake", "amount_uusd": 5_000_000})
    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {key}"}, timeout=60) as http, \
            Client(streamable_http_client(f"{stack.url}/mcp", http_client=http)) as client:
        listed = (await _call(client, "list_devices")).structured_content
        assert device_pub in {d["device_pub"] for d in listed["devices"]}  # type: ignore[index]
        rented = (await _call(client, "rent_device", device_pub=device_pub, max_minutes=2)).structured_content
        lid = rented["lease"]["lease_id"]  # type: ignore[index]
        await until(lambda: _mcp_active(client, lid), within=15, what="MCP lease active")
        shot = await _call(client, "screenshot", lease_id=lid)
        images = [b for b in shot.content if isinstance(b, ImageContent)]
        assert len(images) == 1 and base64.b64decode(images[0].data)[:2] == b"\xff\xd8"
        await _call(client, "tap", lease_id=lid, x=300, y=600)
        await asyncio.sleep(1.0)
        released = (await _call(client, "release_device", lease_id=lid)).structured_content
    closed = LeaseClosed.model_validate(released)
    assert closed.leaf is not None and closed.leaf.device_pub == device_pub
    return closed


async def _mcp_active(client: Client, lid: str) -> bool:
    got = (await _call(client, "get_lease", lease_id=lid)).structured_content
    return bool(got) and got.get("status") == "active"  # type: ignore[union-attr]


async def period_verdicts(validator: RunningValidator, first: int, last: int) -> dict[int, str]:
    return await validator.service.store.period_verdicts(first, last)


async def wait_verdicts(stack: Stack, first: int, last: int, within: float = 20.0) -> list[dict[int, str]]:
    """Wait until both validators judged every period in ``[first, last]``; return their verdicts."""

    async def ready() -> list[dict[int, str]] | None:
        out = [await period_verdicts(v, first, last) for v in stack.validators]
        return out if all(set(range(first, last + 1)) <= set(v) for v in out) else None

    return await until(ready, within=within, interval=0.2, what=f"verdicts for periods {first}..{last}")


async def check_ledger(stack: Stack, first: int, last: int) -> None:
    gw = stack.gateway.gw
    await wait_verdicts(stack, first, last)

    async def all_good() -> bool:  # a verdict computed before the watcher saw the commitment is revised later
        verdicts = [await period_verdicts(v, first, last) for v in stack.validators]
        return all(v.get(p) == PeriodVerdict.GOOD.value for v in verdicts for p in range(first, last + 1))

    try:
        await until(all_good, within=15, interval=0.2, what="GOOD periods")
    except AssertionError:
        details = [await period_verdicts(v, first, last) for v in stack.validators]
        raise AssertionError((details, await commit_lateness_ms(stack, range(first, last + 1)))) from None
    prev = None
    for period in range(first, last + 1):
        pf = await gw.ledger.period_file(period)
        assert pf is not None and pf.commit_block is not None
        verdict, check = verify_period_file(PeriodFile.model_validate_json(pf.model_dump_json()), gw.keys.gateway_key,
                                            prev, expected_period=period)
        assert verdict is PeriodVerdict.GOOD, check.problems
        prev = pf.header_hash

    async def leaves_matched(v: RunningValidator) -> bool:
        rows = await v.service.store.hidden_jobs()
        return bool(rows) and all(r.leaf_status is LeafStatus.MATCH for r in rows if r.leaf_period is not None)

    for validator in stack.validators:
        await until(lambda v=validator: leaves_matched(v), within=20, interval=0.2, what="own hidden-job leaves")


async def comparable_rounds(stack: Stack, *, after_ms: int, periods: Sequence[int], full_from: int
                            ) -> tuple[Round, Round]:
    """Score both validators on the same window, once it covers ``after_ms`` and ``periods``, reaches two periods
    past ``full_from`` (the first period whose available set holds every admitted phone) and both validators agree
    on every period verdict."""

    async def attempt() -> tuple[Round, Round] | None:
        a = await stack.validators[0].service.runner.score_round()
        b = await stack.validators[1].service.runner.score_round()
        if a is None or b is None or a.window != b.window or a.window.end_ms < after_ms:
            return None
        if a.window.last_period < full_from + 2:
            return None
        if a.window.first_period > min(periods) or a.window.last_period < max(periods):
            return None
        verdicts = [{p.period: p.verdict for p in r.inputs.periods} for r in (a, b)]
        if verdicts[0] != verdicts[1] or PeriodVerdict.FILE_UNAVAILABLE in verdicts[0].values():
            return None
        return a, b

    return await until(attempt, within=30, interval=0.3, what="comparable scoring rounds")


def by_hotkey(result_round: Round) -> dict[str, MinerBreakdown]:
    return {m.hotkey: m for m in result_round.result.miners}


def check_scores(stack: Stack, a: Round, b: Round, devices: dict[str, list[str]]) -> None:
    wa, wb = a.result.weights, b.result.weights
    assert wa is not None and wb is not None and set(wa) == set(wb)
    assert all(abs(wa[uid] - wb[uid]) <= 1e-6 for uid in wa), (wa, wb)
    miners = by_hotkey(a)
    m1, m2, m3 = (miners[stack.ids.miners[name]] for name in MINER_NAMES)
    for honest in (m1, m2):
        assert honest.usage_alloc_rao > 0 and honest.availability_frac > 0 and not honest.gated
        assert honest.weight > 0
    assert m1.verified_devices == 3 and m1.duplicate_devices == 0
    assert m2.duplicate_devices == 1 and m2.verified_devices == 2
    clone = next(d for d in m2.devices if d.device_pub == devices["miner-2"][2])
    assert not clone.ok and RejectReason.DUPLICATE in clone.reasons
    untrusted = next(d for d in m3.devices if d.device_pub == devices["miner-3"][0])
    assert not untrusted.ok and RejectReason.UNTRUSTED_ROOT in untrusted.reasons
    assert m3.gated and m3.usage_alloc_rao == 0 and m3.tests_passed == 0 and m3.tests_total == 1
    assert stack.ids.uids["owner"] not in (wa or {})  # never pay the owner uid


async def check_weights_on_chain(stack: Stack) -> None:
    netuid = stack.ids.netuid

    async def set_by_both() -> bool:
        for validator in stack.validators:
            if not any(row[4] for row in await validator.service.store.weight_sets()):
                return False
        return True

    await until(set_by_both, within=20, interval=0.2, what="weights on chain")

    async def incentive() -> bool:
        graph = await stack.chain.metagraph(netuid)
        return all((n := graph.by_hotkey(stack.ids.miners[name])) is not None and n.incentive > 0
                   for name in ("miner-1", "miner-2"))

    await until(incentive, within=20, interval=0.2, what="miner incentive after an epoch")


async def gateway_outage(stack: Stack) -> int:
    """Stop the gateway right after period P-1 is committed and restart it during P+3; returns P."""
    gw = stack.gateway.gw
    period_ms = gw.ledger.period_ms

    async def committed_previous() -> int | None:
        period = now_ms() // period_ms
        head = await gw.ledger.head()
        phase = now_ms() % period_ms
        ok = head is not None and head.period == period - 1 and head.committed and phase < period_ms // 2
        return period if ok else None

    p = await until(committed_previous, within=10, interval=0.02, what="a fresh commitment before the outage")
    await stack.gateway.stop()
    restart_at = (p + 3) * period_ms + 150
    await asyncio.sleep(max(0.0, (restart_at - now_ms()) / 1000))
    await stack.gateway.start()
    return p


async def commit_lateness_ms(stack: Stack, periods: range) -> dict[int, int | None]:
    """Per period: commitment block timestamp minus the commit deadline (negative = in time; diagnostics)."""
    timing = stack.gateway.settings.timing
    out: dict[int, int | None] = {}
    for period in periods:
        pf = await stack.gateway.gw.ledger.period_file(period)
        if pf is None or pf.commit_block is None:
            out[period] = None
            continue
        ts = await stack.chain.block_timestamp_ms(pf.commit_block)
        out[period] = ts - ((period + 1) * timing.ledger_period_ms + int(timing.commit_deadline_s * 1000))
    return out


async def uptime_over(stack: Stack, validator: RunningValidator, periods: range) -> dict[str, float]:
    """Each miner's admitted share of the gateway's up time, from a scoring round whose window covers ``periods``."""

    async def attempt() -> Round | None:
        result_round = await validator.service.runner.score_round()
        if result_round is None or result_round.window.last_period < periods[-1]:
            return None
        assert result_round.window.first_period <= periods[0], "the window passed the outage"
        return result_round

    miners = by_hotkey(await until(attempt, within=15, interval=0.2, what="a window covering the outage"))
    return {name: float(miners[stack.ids.miners[name]].uptime) for name in MINER_NAMES}


# ---------------------------------------------------------------------------------------------- the test


async def test_whole_system_end_to_end(stack: Stack, tmp_path: Path) -> None:
    gw = stack.gateway.gw
    first_period = gw.ledger.first_period
    devices = await start_miners(stack)
    await check_admission(stack, devices)
    full_from = now_ms() // gw.ledger.period_ms + 1

    await run_hidden_jobs(stack, devices)
    shots = tmp_path / "screenshots"
    shots.mkdir()
    rest = await rest_rental(stack, devices["miner-1"][1], shots)
    mcp = await mcp_rental(stack, devices["miner-2"][0])
    assert len(list(shots.glob("*.jpg"))) == 2
    activity_end_ms = now_ms()
    assert rest.leaf is not None and mcp.leaf is not None
    rental_periods = [rest.leaf.period, mcp.leaf.period]

    # Ledger: every period from the gateway's second one through the rentals is GOOD; hidden-job leaves match.
    await until(lambda: _closed_through(stack, max(rental_periods)), within=15, what="periods closed")
    await check_ledger(stack, first_period + 1, max(rental_periods))

    # Scoring: identical weights on both validators; the miners' fates.
    a, b = await comparable_rounds(stack, after_ms=activity_end_ms, periods=rental_periods, full_from=full_from)
    check_scores(stack, a, b, devices)
    await check_weights_on_chain(stack)

    # Outage: exactly the two periods the gateway missed are late (or missing); the rest stays GOOD.
    p = await gateway_outage(stack)
    gw = stack.gateway.gw
    await until(lambda: _closed_through(stack, p + 3), within=15, what="periods after the outage")
    await wait_verdicts(stack, p - 1, p + 3, within=30)

    async def settled() -> bool:
        for validator in stack.validators:
            verdicts = await period_verdicts(validator, p - 1, p + 3)
            if {q for q in verdicts if verdicts[q] in BAD_PERIOD} != {p, p + 1}:
                return False
            if any(verdicts[q] != PeriodVerdict.GOOD.value for q in (p - 1, p + 2, p + 3)):
                return False
        return True

    try:
        await until(settled, within=15, interval=0.2, what="outage verdicts")
    except AssertionError:
        details = [await period_verdicts(v, p - 1, p + 3) for v in stack.validators]
        raise AssertionError((p, details, await commit_lateness_ms(stack, range(p - 1, p + 4)))) from None
    # The outage costs no availability: the periods it covers add no up time (late ones count not at all), and only
    # the hosts' reconnection after the restart (backoff of at most 0.5 s) is time the phones were not admitted.
    uptime = await uptime_over(stack, stack.validators[0], range(p, p + 3))
    assert all(share >= 0.8 for share in uptime.values()), (p, uptime)

    # A restarted miner keeps its device_pubs and is admitted again.
    old = devices["miner-1"]
    await stack.stop_miner("miner-1")
    await until(lambda: not any(d.admitted for d in gw.registry.devices() if d.device_pub in old), within=15,
                what="miner 1 phones leave the pool")
    host = await stack.start_miner("miner-1")
    assert pubs(host) == old
    await until(lambda: all((d := gw.registry.get(p)) is not None and d.admitted for p in old), within=30,
                what="miner 1 phones admitted again")


async def _closed_through(stack: Stack, period: int) -> bool:
    with contextlib.suppress(AssertionError):
        head = await stack.gateway.gw.ledger.head()
        return head is not None and head.period >= period and head.committed
    return False
