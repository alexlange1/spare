"""A full scoring round on the fake chain (honest, clone, untrusted-root and unreliable miners), weights on chain,
the status API, and a restart that counts nothing twice."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from spare.chain.adapter import TxResult
from spare.config import SimPhoneSpec
from spare.protocol.hub import PROBE_PATH
from spare.protocol.status import PeriodVerdict, RejectReason, ValidatorStatus
from spare.validator import hidden_jobs
from spare.validator.probes import active_devices
from spare.validator.service import ValidatorService

from .helpers import Miner, ProbeHost, World, announcement, eventually, make_bundle, serve, validator_service

CLONED_SERIAL = "SPARECLONE0001"


async def _push(world: World, service: ValidatorService, miner: Miner, period: int) -> list[str]:
    pubs = []
    assert miner.host is not None
    for phone in miner.phones:
        bundle = await make_bundle(world, miner, phone, period)
        await miner.host.push(bundle)
        pubs.append(bundle.device_pub)

        async def stored(b=bundle) -> bool:  # noqa: ANN001 - queued, or (an unproven identity) rejected at once
            key = (b.device_pub, b.attest_period, b.miner_hotkey)
            return await service.store.bundle_json(*key) is not None or await service.store.has_verdict(*key)

        await eventually(stored)
    return pubs


async def _counts(service: ValidatorService) -> tuple[int, int, int, int]:
    store = service.store
    return (len(await store.probes(0, 10**12)), len(await store.hidden_jobs()), len(await store.buybacks(0, 10**9)),
            len(await store.weight_sets()))


async def test_full_round_sets_weights_and_survives_restart(world: World, tmp_path: Path,
                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hidden_jobs, "HOLD_RECEIPT_INTERVALS", (0, 0))  # jobs in a fraction of the 8 s window
    state = tmp_path / "validator"
    svc = validator_service(world, state)
    await svc.start()
    try:
        async with serve(svc.app) as port:
            url = f"ws://127.0.0.1:{port}{PROBE_PATH}"
            honest = await world.add_miner(1, [SimPhoneSpec(index=0, seed=1, serial=CLONED_SERIAL),
                                               SimPhoneSpec(index=1, seed=2)])
            clone = await world.add_miner(2, [SimPhoneSpec(index=0, seed=3, serial=CLONED_SERIAL)])
            untrusted = await world.add_miner(3, [SimPhoneSpec(index=0, seed=4, root="untrusted")])
            flaky = await world.add_miner(4, [SimPhoneSpec(index=0, seed=5, session_fail_rate=1.0,
                                                           nonce_drop_rate=1.0)])
            for miner in (honest, clone, untrusted, flaky):
                miner.host = ProbeHost(url, miner, svc.hotkey)
                await miner.host.connect()

            # two attestation periods for the honest miner, one for everyone else
            period = await world.current_attest_period()
            await world.enter_attest_period(period)
            await world.commit_device_set(honest, period, await _push(world, svc, honest, period))
            await world.enter_attest_period(period + 1)
            for miner in (honest, clone, untrusted, flaky):
                await world.commit_device_set(miner, period + 1, await _push(world, svc, miner, period + 1))
            await world.chain.mine(3)
            await svc.bundles.verify_pending()
            await svc.watcher.scan_to_head()
            assert len(await svc.devicesets.commits()) == 5

            # hidden jobs on every verified device, then two probe rounds
            assert await svc.hidden_jobs.ensure_account()
            active = await active_devices(svc.store, period + 1)
            assert len(active) == 4  # the untrusted phone never verifies
            targets = await svc.hidden_jobs.candidates()
            assert sorted(t.device_pub for t in targets) == sorted(active)
            for target in targets:
                assert await svc.hidden_jobs.run_job(target) is not None
            for _ in range(2):
                await svc.prober.probe_all()

            # let the periods close, settle and be committed on time
            await world.advance(10)
            await svc.watcher.scan_to_head()
            verdicts = await svc.ledger.check_once()
            assert await svc.runner.maybe_set_weights()

        current = svc.runner.last_round
        assert current is not None and current.result.weights is not None
        weights = current.result.weights
        uid = {m.hotkey: (await world.chain.metagraph(world.netuid)).uid_of(m.hotkey)
               for m in (honest, clone, untrusted, flaky)}
        honest_w = weights[uid[honest.hotkey]]
        assert abs(sum(weights.values()) - 1) < 1e-9
        assert honest_w > 0.9, (weights, current.result.notes)
        assert weights.get(uid[clone.hotkey], 0.0) == 0.0
        assert weights.get(uid[untrusted.hotkey], 0.0) == 0.0
        assert weights.get(uid[flaky.hotkey], 0.0) < honest_w / 100
        assert all(verdicts[p] is PeriodVerdict.GOOD
                   for p in range(max(current.window.first_period, world.gateway.first_period),
                                  current.window.last_period + 1))
        assert not current.inputs.gateway_fraud and current.result.u_eff > 0

        # the chain took the weights, and the next epoch pays the honest miner
        metagraph = await world.chain.metagraph(world.netuid)
        me = metagraph.by_hotkey(svc.hotkey)
        assert me is not None and me.last_update > 0
        await world.chain.mine(11)
        assert (await world.chain.metagraph(world.netuid)).by_hotkey(honest.hotkey).incentive > 0.9

        # per-miner rows in the status API
        transport = httpx.ASGITransport(app=svc.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://validator") as client:
            status = ValidatorStatus.model_validate((await client.get("/v1/status")).json())
            assert (await client.get("/healthz")).status_code == 200
            assert (await client.get("/readyz")).json()["checks"]["gateway"] is True
            metrics = (await client.get("/metrics")).text
        assert "spare_validator_probes_total" in metrics and "spare_validator_hidden_jobs_total" in metrics
        rows = {m.hotkey: m for m in status.miners}
        assert rows[clone.hotkey].duplicate_devices == 1
        assert rows[untrusted.hotkey].rejected_devices == 1
        assert RejectReason.UNTRUSTED_ROOT in rows[untrusted.hotkey].devices[0].reasons
        assert rows[honest.hotkey].verified_devices == 2
        assert rows[honest.hotkey].tests_passed == 3  # the clone shares device_id with an honest phone
        assert rows[flaky.hotkey].probes_ok == 0 and rows[flaky.hotkey].tests_passed == 0
        assert status.last_weights_block is not None and status.window_end_period == current.window.last_period

        before = await svc.runner.score_round()
        counts = await _counts(svc)
    finally:
        await svc.close()

    # restart on the same state: a full rescan and re-check add nothing and give identical weights
    again = validator_service(world, state)
    await again.start()
    try:
        assert (await again.status()).miners  # the persisted status is served before the first round
        await again.store.set_chain_cursor(0)
        await again.watcher.scan_to_head()
        await again.ledger.check_once()
        after = await again.runner.score_round()
        assert before is not None and after is not None
        assert after.result.weights == before.result.weights
        assert await _counts(again) == counts
        # the interval is over (the epoch was mined): the same weights are set again for the same window
        assert await again.runner.maybe_set_weights()
        probes, jobs, buybacks, weight_sets = await _counts(again)
        assert (probes, jobs, buybacks) == counts[:3]
        latest = (await again.store.weight_sets())[-1]
        assert latest[0] == before.window.end_block and latest[3] == dict(before.result.weights or {})
        # one row per window end block: the same window is never stored twice
        assert weight_sets == counts[3] + (0 if before.window.end_block == current.window.end_block else 1)
    finally:
        await again.close()


async def test_waiting_for_the_weights_interval_reads_no_metagraph(world: World, tmp_path: Path,
                                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    """R.3: the weights loop read the full metagraph every few blocks only to learn whether its interval had passed;
    the due block now follows from the last set, so waiting costs one head read per call. A set that fails sends it
    back to the chain for the due block."""
    svc = validator_service(world, tmp_path / "v")
    await svc.start()
    try:
        miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=40)])
        await world.advance(8)  # settled periods: a scoring window
        period = await world.current_attest_period()
        await world.enter_attest_period(period)
        await svc.bundles.submit(await make_bundle(world, miner, miner.phones[0], period),
                                 await announcement(miner, miner.phones[0]), "relay")
        await svc.bundles.verify_pending()
        reads = 0
        metagraph = world.chain.metagraph

        async def counted(*args: Any, **kwargs: Any) -> Any:
            nonlocal reads
            reads += 1
            return await metagraph(*args, **kwargs)

        monkeypatch.setattr(world.chain, "metagraph", counted)
        assert await svc.runner.maybe_set_weights()  # due at once: nothing was set yet
        interval = world.settings.timing.weights_interval_blocks
        reads = 0
        for _ in range(interval - 2):
            await world.chain.mine(1)
            assert not await svc.runner.maybe_set_weights()
        assert reads == 0
        await world.chain.mine(2)
        assert await svc.runner.maybe_set_weights()
        assert reads == 1  # the scoring round's metagraph at the window-end block

        async def refused(*args: Any, **kwargs: Any) -> TxResult:
            return TxResult(False, message="SettingWeightsTooFast")

        monkeypatch.setattr(world.chain, "set_weights", refused)
        await world.chain.mine(interval)
        reads = 0
        assert not await svc.runner.maybe_set_weights()
        assert not await svc.runner.maybe_set_weights()  # read the due block from the chain again: still due
        assert reads == 1 + 2  # that read, and the two rounds' own
    finally:
        await svc.close()
