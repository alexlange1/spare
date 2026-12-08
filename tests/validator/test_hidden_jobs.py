"""Hidden jobs: pass and fail paths, own-leaf comparison (match and fraud) and receipt audits."""

from __future__ import annotations

from pathlib import Path

from spare.config import SimPhoneSpec
from spare.protocol.devices import ScreenInfo
from spare.validator.hidden_jobs import load_or_create_key_file
from spare.validator.probes import active_devices
from spare.validator.service import ValidatorService
from spare.validator.store import JobOutcome, LeafStatus

from .helpers import Miner, World, announcement, make_bundle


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
    active = await active_devices(service.store, await world.current_attest_period())
    (device_pub,) = [p for p, row in active.items() if row.miner_hotkey == miner.hotkey]
    return await service.hidden_jobs.run_job(device_pub, active[device_pub])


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
    assert [row.miner_hotkey for _, row in candidates] == [verified.hotkey]
    row = await service.hidden_jobs.run_random()
    assert row is not None and row.miner_hotkey == verified.hotkey
    assert 0 < service.hidden_jobs.next_delay_s() < world.settings.timing.hidden_job_interval_s * 1.5
