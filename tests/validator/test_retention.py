"""Nothing the validator stores grows forever (ROB-20, lead decision H.2): explicit horizons per table, pruning that
follows the scoring window, a device-set resolver that leaves old commitments alone, and indexed queries."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest

from spare.crypto.merkle import sorted_ascii_root
from spare.protocol.ledger import AvailableEntry
from spare.validator.devicesets import DeviceSetResolver
from spare.validator.retention import prune_floors
from spare.validator.service import ValidatorService
from spare.validator.store import (
    BuybackRow,
    DeviceSetRow,
    GapRow,
    HiddenJobRow,
    JobOutcome,
    LeafStatus,
    ProbeRow,
    PruneFloors,
    SnapshotRow,
    ValidatorStore,
    VerdictRow,
)
from tests.scoring.builders import adjustment_leaf, lease_id, lease_leaf

from .helpers import World

FLOORS = PruneFloors(block=10, period=20, probe_period=20, job_ms=1_000, attest_period=20, card_period=20)


@pytest.fixture
async def store(tmp_path: Path) -> Any:
    s = ValidatorStore(tmp_path / "v.sqlite3")
    await s.open()
    try:
        yield s
    finally:
        await s.close()


async def _two_of_everything(store: ValidatorStore) -> None:
    """One row below and one at or above ``FLOORS`` in every table the store prunes."""
    old, new = 1, 30
    await store.put_block_times([(5, 1), (50, 2)])
    for block in (5, 50):
        await store.put_snapshot(SnapshotRow(block, 10, 1, 1, None))
    await store.put_buybacks([BuybackRow(block, 1, "stake_burn", "c", "h", 1) for block in (5, 50)])
    await store.add_gap(GapRow(1, 5, 1, 2))
    await store.add_gap(GapRow(8, 20, 3, 4))  # reaches past the floor: still open
    await store.set_watch_block("hk-old", 5)
    await store.set_watch_block("hk-new", 50)
    for end, success in ((3, True), (5, False), (50, False)):
        await store.put_weight_set(end_block=end, window=(0, 1), weights={1: 1.0}, success=success, message="",
                                   tx_block=end + 1 if success else None, now_ms=1)
    await store.set_meta("ledger_from_period", str(old))
    for period in (old, new):
        await store.put_owner_commitments([(period, "ab" * 32, period, period)])
        await store.put_period_file(period, "ab" * 32, "{}", "good", 1)
        await store.put_period_verdict(period, "good", "ab" * 32, 1)
        await store.put_available(period, [AvailableEntry("aa" * 32, 1)], True)
        await store.put_leaf_audit(period, "ls_" + "0" * 24, 0, "receipts", True, "ok")
        await store.put_withheld_audit(period, "ls_" + "1" * 24, 0, "receipts", 1)
        await store.put_fraud("receipts", str(period), period, "x", 1)
        await store.index_card_period(period, [lease_leaf(period, period=period, uid=1, pub=1, amount=5),
                                               adjustment_leaf(period, period=period, uid=1, pub=1, amount=-1)])
        await store.put_probe(ProbeRow(f"{period:064x}", "aa" * 32, "hk", "ok", "link", period, 1))
        await store.put_verdict(VerdictRow(f"{period:02x}" * 32, period, "hk", True, (), (), f"id{period}", b"k",
                                           "Pixel", "pixel", "16", (), False), 1)
        await store.put_kid_binding(f"{period:02x}" * 32, f"id{period}", 1)
        await store.put_device_set_commitment(DeviceSetRow("hk", period, period, 1, "ab" * 32, None))
    for ended in (1, 10**9):
        await store.put_hidden_job(HiddenJobRow(f"ls_{ended:024x}", "aa" * 32, "id", "hk", "seed", JobOutcome.PASSED,
                                                "", None, None, LeafStatus.NONE, ended, ended))


async def test_prune_drops_only_what_is_below_the_floors(store: ValidatorStore) -> None:
    await _two_of_everything(store)
    deleted = await store.prune(FLOORS)
    assert deleted == {table: 1 for table in (
        "blocks", "chain_snapshots", "buyback_events", "scan_gaps", "commitment_watch", "weight_sets", "commitments",
        "period_files", "period_verdicts", "period_available", "period_available_checked", "leaf_audits",
        "withheld_audits", "fraud_evidence", "card_indexed", "probes", "hidden_jobs", "bundle_verdicts",
        "device_set_commitments", "kid_bindings", "card_leases", "card_adjustments")}
    assert await store.block_time(50) == 2 and await store.block_time(5) is None
    assert [g.start for g in await store.scan_gaps()] == [8]
    assert [w[0] for w in await store.weight_sets()] == [3, 50]  # the newest successful weight set stays
    assert await store.last_successful_weight_block() == 4
    assert await store.period_file_periods() == [30] and list(await store.period_verdicts()) == [30]
    assert [row.attest_period for row in await store.verdicts()] == [30]
    assert await store.kid_bindings() == [("1e" * 32, "id30")]  # a binding goes with its phone's last verdict
    assert list(await store.card_leases([lease_id(1), lease_id(30)])) == [lease_id(30)]
    assert await store.get_meta("ledger_from_period") == "20" and await store.get_meta("scan_floor") == "10"
    assert await store.prune(FLOORS) == {}  # nothing left to drop


async def test_the_pruner_follows_the_window_and_nothing_pruned_comes_back(
        world: World, service: ValidatorService, monkeypatch: pytest.MonkeyPatch) -> None:
    for _ in range(8):  # longer than the periods a window keeps: its card periods and their burns' ranges too
        await world.advance(10)
        await service.watcher.scan_to_head()
        await service.ledger.check_once()
    window = await service.runner.window()
    assert window is not None
    floors = prune_floors(window, world.settings.timing)
    assert min(await service.store.period_file_periods()) < floors.period
    deleted = await service.pruner.prune_once()
    assert deleted["period_files"] > 0 and deleted["blocks"] > 0
    assert min(await service.store.period_file_periods()) >= floors.period
    fetched: list[int] = []
    original = service.gateway.period_file

    async def recorded(period: int) -> Any:
        fetched.append(period)
        return await original(period)

    monkeypatch.setattr(service.gateway, "period_file", recorded)
    await world.advance(2)
    await service.watcher.scan_to_head()
    await service.ledger.check_once()
    assert fetched and min(fetched) >= floors.period  # nothing pruned is fetched again
    assert min(await service.store.period_verdicts()) >= floors.period  # nor judged again
    assert await service.runner.score_round() is not None


async def test_old_unresolvable_device_sets_are_not_tried_again(store: ValidatorStore,
                                                                monkeypatch: pytest.MonkeyPatch) -> None:
    apb = 10
    for i in range(1_000):  # commitments that never reproduced, long ago
        period = 1 + i % 50
        await store.put_device_set_commitment(DeviceSetRow(f"hk{i}", period * apb, period, 2, "ab" * 32, None))
    pub = "cd" * 32
    await store.put_bundle(pub, 100, "hk-now", "{}", "probe", 1)
    await store.put_device_set_commitment(DeviceSetRow("hk-now", 100 * apb, 100, 1, sorted_ascii_root([pub]), None))
    lookups = 0
    pushed = store.pushed_device_pubs

    async def counted(miner_hotkey: str, attest_period: int) -> frozenset[str]:
        nonlocal lookups
        lookups += 1
        return await pushed(miner_hotkey, attest_period)

    monkeypatch.setattr(store, "pushed_device_pubs", counted)
    assert await DeviceSetResolver(store, attest_period_blocks=apb).resolve_pending(100) == 1
    assert lookups == 1  # only the open commitment of a period that still takes bundles


@pytest.mark.parametrize(("sql", "index"), [
    ("SELECT device_pub FROM bundle_verdicts WHERE miner_hotkey = 'h' AND attest_period = 1 AND ok = 1",
     "bundle_verdicts_by_hotkey"),
    ("DELETE FROM bundle_verdicts WHERE attest_period < 1", "bundle_verdicts_by_period"),
    ("SELECT * FROM device_set_commitments WHERE attest_period >= 1 AND device_pubs IS NULL", "device_sets_by_period"),
    ("SELECT * FROM commitments WHERE period >= 1", "commitments_by_period"),
    ("DELETE FROM hidden_jobs WHERE ended_ms < 1", "hidden_jobs_by_end"),
    ("SELECT * FROM card_leases WHERE period < 1", "card_leases_by_period"),
])
async def test_growing_tables_are_read_and_pruned_by_index(tmp_path: Path, sql: str, index: str) -> None:
    store = ValidatorStore(tmp_path / "v.sqlite3")
    await store.open()
    await store.close()
    with sqlite3.connect(tmp_path / "v.sqlite3") as db:
        plan = " ".join(str(row[-1]) for row in db.execute("EXPLAIN QUERY PLAN " + sql))
    assert index in plan, plan


async def test_a_schema_4_store_keeps_its_first_verified_period(tmp_path: Path) -> None:
    path = tmp_path / "v.sqlite3"
    store = ValidatorStore(path)
    await store.open()
    for period, verdict in ((5, "bad_sig"), (7, "good"), (9, "good")):
        await store.put_period_file(period, "ab" * 32, "{}", verdict, 1)
    await store.close()
    with sqlite3.connect(path) as db:
        db.execute("UPDATE meta SET value = '4' WHERE key = 'schema_version'")
    store = ValidatorStore(path)
    await store.open()
    try:
        assert await store.get_meta("schema_version") == "5"
        assert await store.meta_int("first_verified_period") == 7  # refunds of older leases cannot be checked
        await store.note_verified_period(9)
        await store.note_verified_period(6)
        assert await store.meta_int("first_verified_period") == 6
    finally:
        await store.close()
