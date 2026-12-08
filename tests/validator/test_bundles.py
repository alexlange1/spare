"""Bundle admission: the honest path, every rejection the validator surfaces, deferral, caching and revocation."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from spare.attestation.bundle import verify_bundle
from spare.attestation.status import StatusListClient
from spare.config import SimPhoneSpec
from spare.protocol.attest import AttestationBundle, anchor_block
from spare.protocol.common import b64e
from spare.protocol.status import RejectReason
from spare.scoring.dedupe import dedupe
from spare.scoring.inputs import KidBinding
from spare.validator import bundles as bundles_module
from spare.validator.runner import device_records, kid_bindings
from spare.validator.service import ValidatorService
from spare.validator.store import VerdictRow

from .helpers import World, announcement, keybox_bundle, make_bundle, validator_service


async def _admit(world: World, service: ValidatorService, bundle: AttestationBundle, miner_index: int = 0,
                 phone_index: int = 0, *, spec_override: dict | None = None) -> None:
    miner = world.miners[miner_index]
    ann = await announcement(miner, miner.phones[phone_index])
    if spec_override:
        ann = ann.model_copy(update={"spec": ann.spec.model_copy(update=spec_override)})
    await service.bundles.submit(bundle, ann, "probe")
    await service.bundles.verify_pending()


async def _verdict(service: ValidatorService, device_pub: str, period: int):
    rows = [r for r in await service.store.verdicts() if r.device_pub == device_pub and r.attest_period == period]
    assert len(rows) == 1
    return rows[0]


async def test_honest_bundle_is_admitted_and_bound(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=1)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    bundle = await make_bundle(world, miner, miner.phones[0], period)
    await _admit(world, service, bundle)
    row = await _verdict(service, bundle.device_pub, period)
    assert row.ok and row.reasons == () and row.device_id
    assert row.model == "Pixel 8a" and row.model_slug == "pixel-8a" and row.android_release == "16"
    assert KidBinding(bundle.device_pub, row.device_id, period) in kid_bindings(await service.store.verdicts())
    # re-sending the identical bundle neither re-verifies nor duplicates anything
    await _admit(world, service, bundle)
    assert len(await service.store.verdicts()) == 1


async def test_bundles_are_verified_on_the_attestation_verifier_threads(world: World, service: ValidatorService,
                                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    """Lead decision L: bundle verification runs on the attestation verifier's own bounded pool (as identities and the
    gateway's bundles do), not on the default executor every other thread offload shares."""
    threads: list[str] = []

    def recording(*args: Any, **kwargs: Any) -> Any:
        threads.append(threading.current_thread().name)
        return verify_bundle(*args, **kwargs)

    monkeypatch.setattr(bundles_module, "verify_bundle", recording)
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=1)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    await _admit(world, service, await make_bundle(world, miner, miner.phones[0], period))
    assert (await _verdict(service, miner.phones[0].agent.device_pub, period)).ok
    assert threads and all(name.startswith("spare-attest") for name in threads)


async def test_identity_verdicts_are_cached_across_periods(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=1)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    await _admit(world, service, await make_bundle(world, miner, miner.phones[0], period))
    await world.enter_attest_period(period + 1)
    bundle = await make_bundle(world, miner, miner.phones[0], period + 1)
    await _admit(world, service, bundle)
    assert (await _verdict(service, bundle.device_pub, period + 1)).ok
    assert service.bundles.identity_cache_size == 1


async def test_rejections_are_surfaced(world: World, service: ValidatorService) -> None:
    untrusted = await world.add_miner(1, [SimPhoneSpec(index=0, seed=2, root="untrusted")])
    unlocked = await world.add_miner(2, [SimPhoneSpec(index=0, seed=3, locked=False)])
    honest = await world.add_miner(3, [SimPhoneSpec(index=0, seed=4), SimPhoneSpec(index=1, seed=5)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)

    b_untrusted = await make_bundle(world, untrusted, untrusted.phones[0], period)
    await _admit(world, service, b_untrusted, 0)
    assert RejectReason.UNTRUSTED_ROOT.value in (await _verdict(service, b_untrusted.device_pub, period)).reasons

    b_unlocked = await make_bundle(world, unlocked, unlocked.phones[0], period)
    await _admit(world, service, b_unlocked, 1)
    assert RejectReason.NOT_LOCKED.value in (await _verdict(service, b_unlocked.device_pub, period)).reasons

    b_spec = await make_bundle(world, honest, honest.phones[0], period)
    await _admit(world, service, b_spec, 2, 0, spec_override={"model": "Pixel 9 Pro"})
    row = await _verdict(service, b_spec.device_pub, period)
    assert not row.ok and RejectReason.MODEL_MISMATCH.value in row.reasons and row.device_id is None

    # a signature by another phone's K_id over this bundle
    good = await make_bundle(world, honest, honest.phones[1], period)
    other = await make_bundle(world, honest, honest.phones[0], period)
    forged = good.model_copy(update={"identity_sig": other.identity_sig})
    await _admit(world, service, forged, 2, 1)
    assert RejectReason.BUNDLE_SIG.value in (await _verdict(service, forged.device_pub, period)).reasons

    # a corrected bundle for the same period replaces the rejection
    await _admit(world, service, good, 2, 1)
    assert (await _verdict(service, good.device_pub, period)).ok


async def test_anchor_and_freshness_rules(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=6), SimPhoneSpec(index=1, seed=7)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    wrong_hash = await world.chain.block_hash(anchor_block(period, world.apb) + 1)
    identity = await miner.phones[0].identity_chain(miner.hotkey)
    proof = await miner.phones[0].serial_attestation(wrong_hash, miner.hotkey)
    honest = await make_bundle(world, miner, miner.phones[0], period)
    lying = honest.model_copy(update={"anchor_block_hash": wrong_hash,
                                      "serial_chain": [b64e(c) for c in proof.serial_chain],
                                      "identity_sig": b64e(proof.identity_sig)})
    assert identity
    await _admit(world, service, lying)
    assert RejectReason.ANCHOR.value in (await _verdict(service, lying.device_pub, period)).reasons

    # a bundle for a period two behind the head is stale
    old = await make_bundle(world, miner, miner.phones[1], period)
    await world.enter_attest_period(period + 2)
    await _admit(world, service, old, 0, 1)
    assert RejectReason.STALE_BUNDLE.value in (await _verdict(service, old.device_pub, period)).reasons


async def test_unfinalized_anchor_waits(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=8)])
    period = await world.current_attest_period() + 1
    await world.mine_to(period * world.apb)  # the anchor exists but is not final yet (lag 2)
    bundle = await make_bundle(world, miner, miner.phones[0], period)
    await _admit(world, service, bundle)
    assert await service.store.verdicts() == []
    await world.chain.mine(3)
    assert await service.bundles.verify_pending() == 1
    assert (await _verdict(service, bundle.device_pub, period)).ok


async def test_status_list_refresh_revokes_stored_devices(world: World, tmp_path: Path) -> None:
    status_file = tmp_path / "status.json"
    status_file.write_text(json.dumps({"entries": {"5ca1ab1e": {"status": "REVOKED"}}}))  # an empty list is refused
    svc = validator_service(world, tmp_path / "v", status_client=StatusListClient(status_file.as_uri()))
    await svc.start()
    try:
        miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=9)])
        period = await world.current_attest_period()
        await world.enter_attest_period(period)
        bundle = await make_bundle(world, miner, miner.phones[0], period)
        await _admit(world, svc, bundle)
        row = await _verdict(svc, bundle.device_pub, period)
        assert row.ok and not row.revoked
        assert await svc.bundles.refresh_status_list() == 0
        status_file.write_text(json.dumps({"entries": {row.cert_serials[1]: {"status": "SUSPENDED"}}}))
        assert await svc.bundles.refresh_status_list() == 1
        row = await _verdict(svc, bundle.device_pub, period)
        assert row.revoked
        metagraph = await world.chain.metagraph(world.netuid)
        (record,) = device_records(await svc.store.verdicts(), metagraph, period)
        assert RejectReason.REVOKED in record.reasons
        assert dedupe([record], (), period).eligible == frozenset()
    finally:
        await svc.close()


async def test_a_keybox_kid_cannot_take_a_victims_device_id(world: World, service: ValidatorService) -> None:
    """DT2-3: one software K_id from a leaked keybox attests its own serial, then a victim's (serial chains cross
    plaintext probe links). Both bundles verify; the K_id is KID_CONFLICT, and the victim, whose binding is older,
    stays eligible instead of losing its device_id at every validator."""
    serial = "SPAREVICTIM00001"
    victim = await world.add_miner(1, [SimPhoneSpec(index=0, seed=10, serial=serial)])
    attacker = await world.add_miner(2, [])
    period = await world.current_attest_period() + 1
    keybox = ec.generate_private_key(ec.SECP256R1())
    await world.enter_attest_period(period)
    await _admit(world, service, await make_bundle(world, victim, victim.phones[0], period))
    await service.bundles.submit(await keybox_bundle(world, attacker.hotkey, "KEYBOX00000001", period,
                                                     identity_key=keybox), None, "probe")
    await world.enter_attest_period(period + 1)
    honest = await make_bundle(world, victim, victim.phones[0], period + 1)
    await _admit(world, service, honest)
    stolen = await keybox_bundle(world, attacker.hotkey, serial, period + 1, identity_key=keybox)
    await service.bundles.submit(stolen, None, "probe")
    await service.bundles.verify_pending()
    rows = await service.store.verdicts()
    assert all(r.ok for r in rows) and len(rows) == 4
    assert (await _verdict(service, stolen.device_pub, period + 1)).device_id == \
        (await _verdict(service, honest.device_pub, period + 1)).device_id
    metagraph = await world.chain.metagraph(world.netuid)
    result = dedupe(device_records(rows, metagraph, period + 1), (), period + 1, kid_bindings(rows))
    assert result.eligible == {honest.device_pub}
    assert result.reasons[stolen.device_pub] == (RejectReason.KID_CONFLICT,)


async def test_a_new_status_list_revokes_bindings_of_the_whole_history(world: World, tmp_path: Path) -> None:
    """DT2-3 residual: a refresh re-checked only the verdicts of the last three periods, so an older ok verdict of a
    keybox revoked since stayed a K_id binding (and could still plant a KID_CONFLICT) until it aged out."""
    status_file = tmp_path / "status.json"
    status_file.write_text(json.dumps({"entries": {"5ca1ab1e": {"status": "REVOKED"}}}))
    svc = validator_service(world, tmp_path / "v", status_client=StatusListClient(status_file.as_uri()))
    await svc.start()
    try:
        miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=9)])
        period = await world.current_attest_period()
        await world.enter_attest_period(period)
        bundle = await make_bundle(world, miner, miner.phones[0], period)
        await _admit(world, svc, bundle)
        row = await _verdict(svc, bundle.device_pub, period)
        assert kid_bindings([row]) == (KidBinding(bundle.device_pub, row.device_id or "", period),)
        await world.enter_attest_period(period + 5)  # the binding is history now, not a recent verdict
        status_file.write_text(json.dumps({"entries": {row.cert_serials[1]: {"status": "REVOKED"}}}))
        assert await svc.bundles.refresh_status_list() == 1
        rows = await svc.store.verdicts()
        assert [r.revoked for r in rows] == [True] and kid_bindings(rows) == ()
        assert await svc.bundles.refresh_status_list() == 0  # marked once
    finally:
        await svc.close()


def test_only_ok_unrevoked_verdicts_bind_a_kid() -> None:
    """DT2-3: the all-time binding table outlived revocations; a binding now stands only while its verdict is ok and
    unrevoked (and in the verdict history scoring reads)."""

    def row(period: int, *, ok: bool = True, revoked: bool = False, device_id: str | None = "id-a") -> VerdictRow:
        return VerdictRow("aa" * 32, period, "hk", ok, (), (), device_id, b"k", "Pixel 8a", "pixel-8a", "16", (),
                          revoked)

    rows = [row(3), row(4, revoked=True, device_id="id-b"), row(5, ok=False, device_id=None)]
    assert kid_bindings(rows) == (KidBinding("aa" * 32, "id-a", 3),)


async def test_junk_for_an_abandoned_device_pub_plants_no_kid_conflict(world: World,
                                                                       service: ValidatorService) -> None:
    owner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=11)])
    stranger = await world.add_miner(2, [SimPhoneSpec(index=0, seed=12)])
    period = await world.current_attest_period() + 2
    await world.enter_attest_period(period)
    bundle = await make_bundle(world, owner, owner.phones[0], period)
    await _admit(world, service, bundle)
    device_id = (await _verdict(service, bundle.device_pub, period)).device_id
    abandoned = "ab" * 32  # the phone's device_pub before it re-enrolled
    await service.store.put_verdict(VerdictRow(abandoned, period - 2, owner.hotkey, True, (), (), device_id, b"k",
                                               "Pixel 8a", "pixel-8a", "16", (), False), 0)
    junk = await make_bundle(world, stranger, stranger.phones[0], period)
    await service.bundles.submit(junk.model_copy(update={"device_pub": abandoned}), None, "probe")
    assert not (await _verdict(service, abandoned, period)).ok  # the stranger's rejected record exists
    metagraph = await world.chain.metagraph(world.netuid)
    rows = await service.store.verdicts()
    result = dedupe(device_records(rows, metagraph, period), (), period, kid_bindings(rows))
    assert result.eligible == {bundle.device_pub}
