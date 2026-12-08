"""Bundle intake bounds and robustness: poisoned bundles, far periods, size and count caps, pruning, the schema
migration, re-verification after a spec change or a fresh status list, and the factory fan-out heuristic."""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from spare.attestation.simca import ChainOptions, SimDevice
from spare.attestation.status import StatusListClient
from spare.config import SimPhoneSpec
from spare.protocol.attest import (
    AttestationBundle,
    anchor_block,
    bundle_preimage,
    device_pub_from_spki,
    enroll_challenge,
    serial_challenge,
)
from spare.protocol.common import b64d, b64e
from spare.protocol.devices import HostInfo
from spare.protocol.hub import PROBE_PATH
from spare.protocol.ledger import AvailableEntry
from spare.protocol.status import RejectReason
from spare.validator import bundles as bundle_module
from spare.validator.runner import device_records, factory_batches
from spare.validator.service import ValidatorService
from spare.validator.store import BuybackRow, ValidatorStore

from .helpers import SIM_CA, ProbeHost, World, announcement, eventually, make_bundle, serve, validator_service

EC_PUBLIC_KEY = bytes.fromhex("06072a8648ce3d0201")


def _poisoned(bundle: AttestationBundle) -> AttestationBundle:
    """An unparseable key algorithm in the serial chain's root: it used to crash every validator."""
    chain = [b64d(c) for c in bundle.serial_chain]
    chain[-1] = chain[-1].replace(EC_PUBLIC_KEY, bytes.fromhex("06072a8648ce3d0209"))
    return bundle.model_copy(update={"serial_chain": [b64e(c) for c in chain]})


async def _verdict(service: ValidatorService, bundle: AttestationBundle):  # noqa: ANN202
    rows = [r for r in await service.store.verdicts() if (r.device_pub, r.attest_period, r.miner_hotkey) ==
            (bundle.device_pub, bundle.attest_period, bundle.miner_hotkey)]
    return rows[0] if rows else None


async def test_a_poisoned_bundle_is_rejected_and_the_validator_keeps_running(world: World,
                                                                            service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=1)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    stop = asyncio.Event()
    runner = asyncio.create_task(service.bundles.run(stop, interval_s=0.1))
    async with serve(service.app) as port:
        host = ProbeHost(f"ws://127.0.0.1:{port}{PROBE_PATH}", miner, service.hotkey)
        await host.connect()
        poisoned = _poisoned(await make_bundle(world, miner, miner.phones[0], period))
        await host.push(poisoned)

        async def rejected() -> bool:
            row = await _verdict(service, poisoned)
            return row is not None and row.reasons == (RejectReason.BAD_CHAIN.value,)

        await eventually(rejected)
        far = poisoned.model_copy(update={"attest_period": 10**9, "anchor_block": anchor_block(10**9, world.apb)})
        await host.push(far)
        await asyncio.sleep(0.3)
        assert not runner.done() and not host.closed
        assert await service.store.bundle_json(far.device_pub, far.attest_period, far.miner_hotkey) is None
        await host.close()
    stop.set()
    await runner


async def test_bundles_outside_the_window_are_never_stored(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=2)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    honest = await make_bundle(world, miner, miner.phones[0], period)
    ann = await announcement(miner, miner.phones[0])
    for i in range(25):  # far-future periods with matching anchors, never final: they used to queue forever
        far = 10**9 + i
        await service.bundles.submit(honest.model_copy(update={"attest_period": far,
                                                               "anchor_block": anchor_block(far, world.apb)}),
                                     ann, "probe")
    await service.bundles.submit(honest.model_copy(update={"anchor_block": honest.anchor_block + 1}), ann, "probe")
    await service.bundles.submit(honest.model_copy(update={"attest_period": period - 3,
                                                           "anchor_block": anchor_block(period - 3, world.apb)}),
                                 ann, "probe")
    assert await service.store.unverified_bundles(0, 10**12) == []
    await service.bundles.submit(honest, ann, "probe")
    assert await service.bundles.verify_pending() == 1
    assert (await _verdict(service, honest)).ok


async def test_unproven_bundles_cost_one_rejection_and_no_storage(world: World, service: ValidatorService) -> None:
    owner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=3)])
    stranger = await world.add_miner(2, [SimPhoneSpec(index=0, seed=4)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    victim = await make_bundle(world, owner, owner.phones[0], period)
    junk = victim.model_copy(update={"miner_hotkey": stranger.hotkey})  # the victim's chains under another hotkey
    for created in range(5):
        await service.bundles.submit(junk.model_copy(update={"created_ms": created}), None, "probe")
    assert await service.store.bundle_json(junk.device_pub, period, stranger.hotkey) is None
    row = await _verdict(service, junk)
    assert row is not None and row.reasons == (RejectReason.CHALLENGE.value,)
    await service.bundles.submit(victim, None, "relay")  # the real owner is unaffected
    await service.bundles.verify_pending()
    assert (await _verdict(service, victim)).ok


async def test_replacements_per_period_are_capped(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=5)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    ann = await announcement(miner, miner.phones[0])
    good = await make_bundle(world, miner, miner.phones[0], period)
    other_key = await make_bundle(world, miner, miner.phones[0], period)  # signed over another K_ser
    bad = good.model_copy(update={"identity_sig": other_key.identity_sig})
    for created in range(bundle_module.MAX_BUNDLES_PER_PERIOD):  # each a different rejected bundle
        await service.bundles.submit(bad.model_copy(update={"created_ms": created}), ann, "probe")
        await service.bundles.verify_pending()
    await service.bundles.submit(good, ann, "probe")  # one too many for this period
    assert await service.bundles.verify_pending() == 0
    row = await _verdict(service, good)
    assert row is not None and not row.ok


async def test_old_bundles_and_stale_announcements_are_pruned(world: World, tmp_path: Path) -> None:
    service = validator_service(world, tmp_path / "v")
    await service.start()
    try:
        miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=6)])
        period = await world.current_attest_period()
        await world.enter_attest_period(period)
        bundle = await make_bundle(world, miner, miner.phones[0], period)
        await service.bundles.submit(bundle, await announcement(miner, miner.phones[0]), "probe")
        await service.bundles.verify_pending()
        await service.store.put_device("ab" * 32, miner.hotkey, "{}", "{}", 0)  # an announcement nobody refreshed
        await world.enter_attest_period(period + bundle_module.BUNDLE_KEEP_PERIODS)
        await service.bundles.verify_pending()
        assert await service.store.bundle_json(bundle.device_pub, period, miner.hotkey) is None
        assert (await _verdict(service, bundle)).ok  # the verdict stays
        assert await service.store.device_spec_json("ab" * 32, miner.hotkey) is None
        assert await service.store.device_spec_json(bundle.device_pub, miner.hotkey) is not None
    finally:
        await service.close()


async def test_a_changed_spec_reverifies_the_rejection(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=7)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    honest = await announcement(miner, miner.phones[0])
    lying = honest.model_copy(update={"spec": honest.spec.model_copy(update={"model": "Pixel 9 Pro"})})
    bundle = await make_bundle(world, miner, miner.phones[0], period)
    await service.bundles.submit(bundle, lying, "probe")
    await service.bundles.verify_pending()
    assert RejectReason.MODEL_MISMATCH.value in (await _verdict(service, bundle)).reasons
    assert await service.bundles.announce(miner.hotkey, honest)  # the host fixed its announcement
    assert await _verdict(service, bundle) is None
    await service.bundles.verify_pending()
    assert (await _verdict(service, bundle)).ok


async def test_a_fresh_status_list_reverifies_stale_rejections(world: World, tmp_path: Path) -> None:
    status_file = tmp_path / "status.json"
    status_file.write_text(json.dumps({"entries": {"5ca1ab1e": {"status": "REVOKED"}}}))  # an empty list is refused
    old = datetime(2026, 1, 1, tzinfo=UTC).timestamp()
    os.utime(status_file, (old, old))  # a copy nobody updated for months
    service = validator_service(world, tmp_path / "v", status_client=StatusListClient(status_file.as_uri()))
    await service.start()
    try:
        miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=8)])
        period = await world.current_attest_period()
        await world.enter_attest_period(period)
        bundle = await make_bundle(world, miner, miner.phones[0], period)
        await service.bundles.submit(bundle, await announcement(miner, miner.phones[0]), "probe")
        await service.bundles.verify_pending()
        assert (await _verdict(service, bundle)).reasons == (RejectReason.STATUS_LIST_STALE.value,)
        status_file.write_text(json.dumps({"entries": {"5ca1ab1e": {"status": "REVOKED"}}}))  # downloads work again
        await service.bundles.refresh_status_list()
        await service.bundles.verify_pending()
        assert (await _verdict(service, bundle)).ok
    finally:
        await service.close()


SCHEMA_V1 = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO meta VALUES ('schema_version', '1');
CREATE TABLE devices (
    device_pub TEXT PRIMARY KEY, miner_hotkey TEXT NOT NULL, spec_json TEXT NOT NULL, host_json TEXT NOT NULL,
    updated_ms INTEGER NOT NULL, gone INTEGER NOT NULL DEFAULT 0);
INSERT INTO devices VALUES ('aa', 'hotkey-1', '{"spec": 1}', '{}', 5, 0);
CREATE TABLE bundles (
    device_pub TEXT NOT NULL, attest_period INTEGER NOT NULL, miner_hotkey TEXT NOT NULL, bundle_json TEXT NOT NULL,
    source TEXT NOT NULL, received_ms INTEGER NOT NULL, PRIMARY KEY (device_pub, attest_period, miner_hotkey));
CREATE TABLE bundle_verdicts (
    device_pub TEXT NOT NULL, attest_period INTEGER NOT NULL, miner_hotkey TEXT NOT NULL, ok INTEGER NOT NULL,
    reasons TEXT NOT NULL, shadow_reasons TEXT NOT NULL, device_id TEXT, identity_spki TEXT, model TEXT,
    model_slug TEXT, android_release TEXT, cert_serials TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
    verified_ms INTEGER NOT NULL, PRIMARY KEY (device_pub, attest_period, miner_hotkey));
INSERT INTO bundle_verdicts VALUES ('aa', 3, 'hotkey-1', 1, '[]', '[]', 'id', NULL, NULL, NULL, NULL, '[]', 0, 7);
"""


async def test_a_schema_1_store_is_migrated(tmp_path: Path) -> None:
    path = tmp_path / "validator.sqlite3"
    with sqlite3.connect(path) as db:
        db.executescript(SCHEMA_V1)
    store = ValidatorStore(path)
    await store.open()
    try:
        assert await store.get_meta("schema_version") == "5"
        assert await store.device_spec_json("aa", "hotkey-1") == '{"spec": 1}'
        assert await store.put_device("aa", "hotkey-2", '{"spec": 2}', "{}", 9) is None  # its own row per hotkey
        assert await store.device_spec_json("aa", "hotkey-1") == '{"spec": 1}'
        (row,) = await store.verdicts()
        assert row.ok and row.factory_batches == ()
        assert await store.put_bundle("aa", 4, "hotkey-1", "{}", "probe", 1)
        assert await store.replace_bundle("aa", 4, "hotkey-1", "{1}", "probe", 2, max_attempts=2)
        assert not await store.replace_bundle("aa", 4, "hotkey-1", "{2}", "probe", 3, max_attempts=2)
    finally:
        await store.close()


async def test_a_schema_2_store_starts_its_ledger_checks_over(tmp_path: Path) -> None:
    """Period files from before up_ms cannot be read: schema 3 drops them and what was derived from them, and keeps
    everything else (bundle verdicts, probes)."""
    path = tmp_path / "validator.sqlite3"
    store = ValidatorStore(path)
    await store.open()
    await store.put_period_file(7, "ab" * 32, '{"header": {"v": 1}}', "good", 1)
    await store.put_period_verdict(7, "good", "ab" * 32, 1)
    await store.set_meta("ledger_from_period", "5")
    await store.set_meta("first_ledger_period", "5")
    await store.put_kid_binding("aa", "id", 1)
    await store.close()
    with sqlite3.connect(path) as db:  # back to the schema 2 layout
        db.executescript("""
            DROP TABLE period_available;
            CREATE TABLE period_available (period INTEGER NOT NULL, device_pub TEXT NOT NULL,
                                           PRIMARY KEY (period, device_pub));
            INSERT INTO period_available VALUES (7, 'aa');
            INSERT INTO period_available_checked VALUES (7, 1);
            UPDATE meta SET value = '2' WHERE key = 'schema_version';""")
    store = ValidatorStore(path)
    await store.open()
    try:
        assert await store.get_meta("schema_version") == "5"
        assert await store.period_file_periods() == [] and await store.period_verdicts() == {}
        assert [await store.get_meta(key) for key in ("ledger_from_period", "first_ledger_period")] == [None, None]
        assert await store.available_checked(7) is None and await store.verified_available(0, 10) == {}
        assert await store.kid_bindings() == [("aa", "id")]
        await store.put_available(7, [AvailableEntry("aa" * 32, 900, 1, 0)], True)
        assert await store.verified_available(0, 10) == {7: (AvailableEntry("aa" * 32, 900, 1, 0),)}
    finally:
        await store.close()


async def test_a_schema_3_store_starts_its_ledger_checks_over(tmp_path: Path) -> None:
    """Period files from before gamma_spent_cum_uusd and buyback hotkeys cannot be read: schema 4 drops them and
    what was derived from them, and keeps everything else (buyback events, bindings)."""
    path = tmp_path / "validator.sqlite3"
    store = ValidatorStore(path)
    await store.open()
    await store.put_period_file(7, "ab" * 32, '{"header": {"gamma_spent_cum": 0}}', "good", 1)
    await store.put_period_verdict(7, "good", "ab" * 32, 1)
    await store.put_available(7, [AvailableEntry("aa" * 32, 900, 1, 0)], True)
    await store.set_meta("ledger_from_period", "5")
    await store.put_kid_binding("aa", "id", 1)
    await store.put_buybacks([BuybackRow(9, 1, "stake_burn", "cold", "hot", 5)])
    await store.close()
    with sqlite3.connect(path) as db:
        db.execute("UPDATE meta SET value = '3' WHERE key = 'schema_version'")
    store = ValidatorStore(path)
    await store.open()
    try:
        assert await store.get_meta("schema_version") == "5"
        assert await store.period_file_periods() == [] and await store.period_verdicts() == {}
        assert await store.get_meta("ledger_from_period") is None and await store.verified_available(0, 10) == {}
        assert await store.kid_bindings() == [("aa", "id")] and len(await store.buybacks(0, 10)) == 1
    finally:
        await store.close()


# ---------------------------------------------------------------------------------------------- factory fan-out


async def _factory_bundle(world: World, hotkey: str, serial: str, period: int) -> AttestationBundle:
    """A keybox-style bundle: both chains hang off the sim CA's one factory batch key."""
    identity_key, serial_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    device = SimDevice(serial=serial)
    keybox = ChainOptions(factory=True)
    now = datetime.now(UTC)
    identity = SIM_CA.make_identity_chain(identity_key.public_key(), challenge=enroll_challenge(hotkey),
                                          device=device, now=now, options=keybox)
    anchor = anchor_block(period, world.apb)
    anchor_hash = await world.chain.block_hash(anchor)
    identity_spki = _spki(identity_key)
    serial_chain = SIM_CA.make_serial_chain(serial_key.public_key(), device=device, now=now, options=keybox,
                                            challenge=serial_challenge(anchor_hash, hotkey, identity_spki))
    signature = identity_key.sign(bundle_preimage(anchor_hash, hotkey, _spki(serial_key)), ec.ECDSA(hashes.SHA256()))
    return AttestationBundle(miner_hotkey=hotkey, device_pub=device_pub_from_spki(identity_spki), attest_period=period,
                             anchor_block=anchor, anchor_block_hash=anchor_hash,
                             identity_chain=[b64e(c) for c in identity], serial_chain=[b64e(c) for c in serial_chain],
                             identity_sig=b64e(signature), host=HostInfo(country="DE"), created_ms=world.clock())


def _spki(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


async def test_factory_fanout_is_counted_and_flagged(world: World, service: ValidatorService) -> None:
    keybox = await world.add_miner(1, [])
    other = await world.add_miner(2, [])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    bundles = [await _factory_bundle(world, keybox.hotkey, f"KEYBOX{i:04d}", period) for i in range(3)]
    for bundle in bundles:
        await service.bundles.submit(bundle, None, "relay")
    await service.bundles.verify_pending()
    rows = await service.store.verdicts()
    assert all(r.ok and len(r.factory_batches) == 1 for r in rows) and len(rows) == 3
    (batch,) = factory_batches(rows, max_per_hotkey=16)
    assert (batch.device_ids, batch.hotkeys, batch.flagged) == (3, 1, False)
    (flagged,) = factory_batches(rows, max_per_hotkey=2)
    assert flagged.flagged and flagged.batch == batch.batch
    metagraph = await world.chain.metagraph(world.netuid)
    records = device_records(rows, metagraph, period, flagged_batches=frozenset({flagged.batch}))
    assert all(RejectReason.FACTORY_FANOUT in r.shadow_reasons and not r.reasons for r in records)
    # The same batch key under a second hotkey is flagged whatever the count.
    await service.bundles.submit(await _factory_bundle(world, other.hotkey, "KEYBOX9999", period), None, "relay")
    await service.bundles.verify_pending()
    (shared,) = factory_batches(await service.store.verdicts(), max_per_hotkey=16)
    assert (shared.device_ids, shared.hotkeys, shared.flagged) == (4, 2, True)
    # A scoring round reports it in the status document and on every phone behind it (shadow only).
    await world.advance(10)
    await service.watcher.scan_to_head()
    await service.ledger.check_once()
    assert await service.runner.score_round() is not None
    status = await service.runner.status()
    assert status.factory_batches == [shared]
    shadows = {v.device_pub: v.shadow_reasons for m in status.miners for v in m.devices}
    assert len(shadows) == 4 and all(RejectReason.FACTORY_FANOUT in s for s in shadows.values())
