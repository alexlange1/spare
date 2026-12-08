"""Hidden jobs: pass and fail paths, the check page only the validator can serve, jobs drawn from their seed,
phones reached only through the relay, failure attribution, own-leaf comparison (match and fraud), receipt audits
and the job loop."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from spare.config import Network, Profile, Settings, SimPhoneSpec
from spare.phones.sim.screen import BROWSER_PACKAGE
from spare.protocol.devices import ScreenInfo
from spare.protocol.jobs import check_page_texts
from spare.protocol.leases import (
    Action,
    ActionResult,
    ActionType,
    ListElementsAction,
    OpenUrlAction,
    SwipeAction,
    TapAction,
    UiElement,
)
from spare.validator import hidden_jobs
from spare.validator.check_page import CheckPages
from spare.validator.hidden_jobs import (
    JOB_MINUTES,
    Check,
    HiddenJobRunner,
    HiddenJobSettings,
    load_or_create_key_file,
    plan_job,
)
from spare.validator.service import ValidatorService
from spare.validator.store import JobOutcome, LeafStatus

from .helpers import Miner, World, announcement, eventually, make_bundle, validator_service


async def admit(world: World, service: ValidatorService, miner: Miner, *, screen: ScreenInfo | None = None) -> None:
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    for phone in miner.phones:
        ann = await announcement(miner, phone)
        if screen is not None:
            ann = ann.model_copy(update={"spec": ann.spec.model_copy(update={"screen": screen})})
        await service.bundles.submit(await make_bundle(world, miner, phone, period), ann, "probe")
    await service.bundles.verify_pending()


async def _job(world: World, service: ValidatorService, miner: Miner):
    assert await service.hidden_jobs.ensure_account()
    (target,) = [t for t in await service.hidden_jobs.candidates() if t.verdict.miner_hotkey == miner.hotkey]
    return await service.hidden_jobs.run_job(target)


async def _settle_ledger(world: World, service: ValidatorService) -> None:
    await world.advance(5)
    await service.watcher.scan_to_head()
    await service.ledger.check_once()


async def test_account_is_created_and_saved_on_dev_networks(world: World, service: ValidatorService,
                                                            tmp_path: Path) -> None:
    assert await service.hidden_jobs.ensure_account()
    key = load_or_create_key_file(tmp_path / "validator" / "renter_api_key")
    assert key is not None and key.startswith("spk_")
    assert (tmp_path / "validator" / "renter_api_key").stat().st_mode & 0o777 == 0o600
    assert world.gateway.accounts[key] > 0


async def test_passing_job_and_matching_leaf(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=1)])
    await admit(world, service, miner)
    row = await _job(world, service, miner)
    assert row is not None and row.outcome is JobOutcome.PASSED, row and row.reason
    assert row.leaf_status is LeafStatus.PENDING and row.lease_closed and len(row.seed) == 32
    assert row.device_id
    await _settle_ledger(world, service)
    (stored,) = await service.store.hidden_jobs()
    assert stored.leaf_status is LeafStatus.MATCH
    audits = await service.store.leaf_audits(stored.leaf_period or 0)
    assert [(a[0], a[2], a[3]) for a in audits] == [(row.lease_id, "receipts", True)]
    assert await service.store.fraud_evidence() == []


async def test_provisioning_failure_fails_the_job(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=2, session_fail_rate=1.0)])
    await admit(world, service, miner)
    row = await _job(world, service, miner)
    assert row is not None and row.outcome is JobOutcome.FAILED and "provisioning_failed" in row.reason
    assert row.leaf_status is LeafStatus.NONE


async def test_wrong_screen_fails_the_job(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=3)])
    await admit(world, service, miner, screen=ScreenInfo(width=1080, height=1920, density_dpi=420))
    row = await _job(world, service, miner)
    assert row is not None and row.outcome is JobOutcome.FAILED and "aspect" in row.reason


async def test_tampered_published_leaf_is_fraud(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=4)])
    await admit(world, service, miner)
    row = await _job(world, service, miner)
    assert row is not None and row.outcome is JobOutcome.PASSED
    gw = world.gateway
    leaves = gw.pending_leaves[row.leaf_period or 0]
    (leaf,) = [lf for lf in leaves if lf.lease_id == row.lease_id]
    tampered = leaf.model_copy(update={"billed_ms": leaf.billed_ms // 2,
                                       "amount_uusd": (leaf.billed_ms // 2) * leaf.price_uusd_per_min // 60_000})
    leaves[leaves.index(leaf)] = tampered
    await _settle_ledger(world, service)
    (stored,) = await service.store.hidden_jobs()
    assert stored.leaf_status is LeafStatus.MISMATCH
    fraud = await service.store.fraud_evidence()
    assert ("hidden_leaf", row.lease_id) in {(k, r) for k, r, *_ in fraud}


async def test_withheld_receipts_are_fraud(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=5)])
    await admit(world, service, miner)
    row = await _job(world, service, miner)
    assert row is not None and row.outcome is JobOutcome.PASSED
    world.gateway.bad_receipts.add(row.lease_id)
    await _settle_ledger(world, service)
    fraud = {(k, r) for k, r, *_ in await service.store.fraud_evidence()}
    assert ("receipts", f"{row.leaf_period}:{row.lease_id}") in fraud


async def test_random_targets_skip_unverified_and_owner_devices(world: World, service: ValidatorService) -> None:
    verified = await world.add_miner(1, [SimPhoneSpec(index=0, seed=6)])
    await world.add_miner(2, [SimPhoneSpec(index=0, seed=7)])  # never admitted
    await admit(world, service, verified)
    assert await service.hidden_jobs.ensure_account()
    candidates = await service.hidden_jobs.candidates()
    assert [target.verdict.miner_hotkey for target in candidates] == [verified.hotkey]
    target = await service.hidden_jobs.pick()
    assert target is not None
    row = await service.hidden_jobs.run_job(target)
    assert row is not None and row.miner_hotkey == verified.hotkey
    assert 0 < service.hidden_jobs.next_delay_s() < world.settings.timing.hidden_job_interval_s * 1.5


async def test_a_host_that_makes_up_the_check_page_fails(world: World, service: ValidatorService,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    """ECO-4: a host that answers ``list_elements`` with texts made from the URL and its own phone, without loading the
    page, cannot show the code that only the validator's page carries."""
    monkeypatch.setattr(hidden_jobs, "CHECK_PAGE_ACTIONS", 1)  # give up on the page after 4 s, not 13 s
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=11)])
    await admit(world, service, miner)
    phone = miner.phones[0]
    perform = phone.perform
    opened: list[str] = []

    async def made_up(action: Action, timeout_s: float | None = None) -> ActionResult:
        if isinstance(action, OpenUrlAction):
            opened.append(action.url)
            return ActionResult(ok=True, action=ActionType.OPEN_URL, latency_ms=3)  # the phone never sees it
        if isinstance(action, ListElementsAction) and opened:
            spec = await phone.spec()
            texts = check_page_texts(opened[-1].rsplit("/", 1)[-1], model=spec.model,
                                     android_release=spec.android_release, width=spec.screen.width,
                                     height=spec.screen.height, code="?")[:4]  # all a host can know
            elements = tuple(UiElement(ref=f"@e{i + 1}", text=text, bounds=(0, 100 * i, 500, 100 * i + 80))
                             for i, text in enumerate(texts))
            return ActionResult(ok=True, action=ActionType.LIST_ELEMENTS, latency_ms=3, elements=elements)
        return await perform(action, timeout_s)

    phone.perform = made_up  # type: ignore[method-assign]
    row = await _job(world, service, miner)
    assert row is not None and row.outcome is JobOutcome.FAILED, row and row.reason
    assert row.reason == "check page incomplete: 1 of 5 texts missing; the page was never loaded"
    assert opened and phone.screen.foreground_package != BROWSER_PACKAGE


def test_jobs_are_drawn_from_their_seed() -> None:
    """ECO-4 / DT-4: lease length, hold, step order and extra actions differ between jobs; one seed is one job."""
    screen = ScreenInfo(width=1080, height=2400, density_dpi=420)
    plans = [plan_job(f"seed-{i}", screen=screen, hold_s=(60.0, 240.0)) for i in range(300)]
    assert plan_job("seed-7", screen=screen, hold_s=(60.0, 240.0)) == plans[7]
    assert {plan.max_minutes for plan in plans} == set(JOB_MINUTES)
    assert len({plan.token for plan in plans}) == len(plans)
    assert len({tuple(type(step).__name__ if not isinstance(step, Check) else step.value for step in plan.steps)
                for plan in plans}) > 20
    assert len({plan.steps.index(Check.PAGE) for plan in plans}) == 5  # the check page comes anywhere
    holds = []
    for plan in plans:
        assert sorted(step.value for step in plan.steps if isinstance(step, Check)) == ["check_page", "screenshot"]
        extras = [step for step in plan.steps if not isinstance(step, Check)]
        assert 1 <= len(extras) <= 3 and all(isinstance(step, TapAction | SwipeAction) for step in extras)
        for tap in (step for step in extras if isinstance(step, TapAction)):
            assert 270 <= (tap.x or 0) < 810 and 600 <= (tap.y or 0) < 1800
        assert len(plan.pauses_s) == len(plan.steps) + 1 and min(plan.pauses_s) >= 0
        holds.append(sum(plan.pauses_s))
        assert 60 - 1e-9 <= holds[-1] <= min(240, plan.max_minutes * 30) + 1e-9
    assert min(holds) < 80 and max(holds) > 200


async def test_a_phone_reached_only_through_the_relay_is_tested(world: World, service: ValidatorService) -> None:
    """DT-7: without an announcement on this validator's probe link, the job takes the screen from the gateway's
    offer, runs and is recorded (it used to be skipped for good, leaving the phone untested)."""
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=21)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    bundle = await make_bundle(world, miner, miner.phones[0], period)
    world.gateway.relay_bundles.append(bundle)
    assert await service.bundles.fetch_relay(service.gateway) == 1
    await service.bundles.verify_pending()
    assert await service.store.device_spec_json(bundle.device_pub, miner.hotkey) is None
    row = await _job(world, service, miner)
    assert row is not None and row.outcome is JobOutcome.PASSED, row and row.reason
    assert [job.lease_id for job in await service.store.hidden_jobs()] == [row.lease_id]


async def test_a_job_the_gateway_broke_off_stays_aborted(world: World, service: ValidatorService) -> None:
    """E.3: the gateway restarts in the middle of a job and the phone's host is not back within the grace, so the
    lease ends ``DEVICE_LOST``; the job saw the gateway fail, so it is aborted and not counted against the miner."""
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=22)])
    await admit(world, service, miner)
    world.gateway.restart_loses_host = True
    row = await _job(world, service, miner)
    assert row is not None and row.outcome is JobOutcome.ABORTED, row and row.reason
    assert row.lease_closed is not None and '"end_reason":"device_lost"' in row.lease_closed


async def test_the_job_loop_runs_jobs_side_by_side_and_releases_them_when_stopped(
        world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Jobs hold their phone for a while, so the loop runs several at once (never two on one phone); stopping the
    loop cancels the running jobs, which release their leases."""
    monkeypatch.setattr(hidden_jobs, "HOLD_RECEIPT_INTERVALS", (40, 40))  # 20 s: still running when stopped
    service = validator_service(world, tmp_path / "v")
    await service.start()
    try:
        miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=23), SimPhoneSpec(index=1, seed=24)])
        await admit(world, service, miner)
        monkeypatch.setattr(service.hidden_jobs, "next_delay_s", lambda: 0.05)
        stop = asyncio.Event()
        loop = asyncio.create_task(service.hidden_jobs.run(stop))
        leases = world.gateway.leases

        async def both_running() -> bool:
            return sum(1 for lease in leases.values() if lease.closed is None) == 2

        await eventually(both_running)
        await asyncio.sleep(0.3)
        assert len(leases) == 2  # one job per phone, however often the loop looks for work
        stop.set()
        await asyncio.wait_for(loop, 10)
        assert all(lease.closed is not None for lease in leases.values())
        assert await service.store.hidden_jobs() == []  # a cancelled job is not recorded
    finally:
        await service.close()


def test_with_no_phone_to_test_the_loop_looks_again_within_a_minute() -> None:
    """A fresh validator has no verified phone yet: it must not wait a whole per-device interval (a day in prod)."""
    settings = HiddenJobSettings.from_settings(Settings(network=Network.MOCK, profile=Profile.PROD))
    runner = HiddenJobRunner(None, None, settings=settings, pages=CheckPages(),  # type: ignore[arg-type]
                             api_key_file=None, current_attest_period=_no_period)
    assert settings.interval_s == 86_400
    assert all(30 <= runner.next_delay_s() < 90 for _ in range(100))


async def _no_period() -> int:
    return 0
