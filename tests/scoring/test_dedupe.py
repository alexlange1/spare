"""Eligibility, keeper selection and KID_CONFLICT."""

from __future__ import annotations

from dataclasses import replace

from hypothesis import given, settings
from hypothesis import strategies as st

from spare.protocol.status import RejectReason
from spare.scoring import DeviceSetCommit, KidBinding, commitment_run, dedupe, kid_conflicts
from spare.scoring.dedupe import _commit_index

from .builders import CUR, commits_for, device_id, device_pub, device_records, hotkey, record

ALL = frozenset(range(CUR - 5, CUR + 1))


def commit(uid: int, period: int, block: int, *pubs: int) -> DeviceSetCommit:
    return DeviceSetCommit(hotkey(uid), period, block, frozenset(device_pub(p) for p in pubs))


def test_longest_run_keeps_the_device() -> None:
    a = record(1, uid=1, dev_id=7, periods=ALL)
    b = record(2, uid=2, dev_id=7, periods=ALL)
    commits = [commit(1, p, p * 10, 1) for p in (8, 9, 10)] + [commit(2, p, p * 10, 2) for p in (5, 6, 7, 9, 10)]
    result = dedupe([b, a], commits, CUR)
    assert result.eligible == {device_pub(1)}
    assert result.reasons[device_pub(2)] == (RejectReason.DUPLICATE,)
    assert result.runs[device_pub(1)].length == 3
    assert result.runs[device_pub(2)].length == 2, "the gap at period 8 breaks uid 2's run"


def test_run_may_end_at_previous_period() -> None:
    a = record(1, uid=1, periods=ALL)
    index = _commit_index([commit(1, 8, 80, 1), commit(1, 9, 90, 1)])
    run = commitment_run(a, index, CUR)
    assert (run.length, run.start_block) == (2, 80)


def test_run_needs_verified_bundles() -> None:
    a = record(1, uid=1, periods=frozenset({CUR}))
    index = _commit_index([commit(1, p, p, 1) for p in range(5, 11)])
    assert commitment_run(a, index, CUR).length == 1


def test_tie_on_run_goes_to_earliest_first_commit_block() -> None:
    a = record(1, uid=1, dev_id=7, periods=ALL)
    b = record(2, uid=2, dev_id=7, periods=ALL)
    commits = [commit(1, 9, 95, 1), commit(1, 10, 100, 1), commit(2, 9, 91, 2), commit(2, 10, 101, 2)]
    assert dedupe([a, b], commits, CUR).eligible == {device_pub(2)}


def test_earliest_block_counts_when_committed_twice() -> None:
    a = record(1, uid=1, dev_id=7, periods=ALL)
    b = record(2, uid=2, dev_id=7, periods=ALL)
    commits = [commit(1, 10, 120, 1), commit(1, 10, 99, 1), commit(2, 10, 100, 2)]
    assert dedupe([b, a], commits, CUR).eligible == {device_pub(1)}


def test_full_tie_goes_to_lowest_uid() -> None:
    a = record(1, uid=5, dev_id=7)
    b = record(2, uid=3, dev_id=7)
    assert dedupe([a, b], [], CUR).eligible == {device_pub(2)}


def test_same_uid_tie_goes_to_lowest_device_pub() -> None:
    a = record(1, uid=3, dev_id=7)
    b = record(2, uid=3, dev_id=7)
    assert dedupe([a, b], [], CUR).eligible == {min(device_pub(1), device_pub(2))}


def test_stale_and_rejected_devices_are_not_candidates() -> None:
    stale = record(1, uid=1, dev_id=7, periods=frozenset({CUR - 2}))
    revoked = record(2, uid=2, dev_id=7, reasons=(RejectReason.REVOKED,))
    fresh = record(3, uid=9, dev_id=7)
    result = dedupe([stale, revoked, fresh], [commit(1, p, p, 1) for p in range(11)], CUR)
    assert result.eligible == {device_pub(3)}, "a long run on a stale bundle cannot keep the device"
    assert result.reasons[device_pub(1)] == (RejectReason.STALE_BUNDLE,)
    assert result.reasons[device_pub(2)] == (RejectReason.REVOKED,)


def test_previous_period_bundle_is_enough() -> None:
    assert dedupe([record(1, uid=1, periods=frozenset({CUR - 1}))], [], CUR).eligible == {device_pub(1)}


def test_kid_conflict_rejects_both_identities() -> None:
    # device_pub 1 shows up with device_id 1 now and with device_id 2 in history.
    a = record(1, uid=1, dev_id=1)
    other_phone = record(2, uid=2, dev_id=2)
    bystander = record(3, uid=3, dev_id=3)
    result = dedupe([a, other_phone, bystander], [], CUR, [KidBinding(device_pub(1), device_id(2))])
    assert result.eligible == {device_pub(3)}
    assert RejectReason.KID_CONFLICT in result.reasons[device_pub(1)]
    assert RejectReason.KID_CONFLICT in result.reasons[device_pub(2)]


def test_kid_conflicts_helper() -> None:
    bad_pubs, bad_ids = kid_conflicts([record(1, uid=1, dev_id=1)], [KidBinding(device_pub(1), device_id(5))])
    assert bad_pubs == {device_pub(1)}
    assert bad_ids == {device_id(1), device_id(5)}
    assert kid_conflicts([record(1, uid=1)], [KidBinding(device_pub(1), device_id(1))]) == (frozenset(), frozenset())


def test_a_never_verified_placeholder_plants_no_kid_conflict() -> None:
    # The phone re-enrolled long ago: device_pub 1 (old K_id) and device_pub 2 (its K_id now) are bound to device_id 7.
    # A stranger pushes junk for the abandoned device_pub 1: a record with a placeholder id and no verified period.
    placeholder = record(1, uid=9, periods=frozenset(), reasons=(RejectReason.BAD_CHAIN,))
    placeholder = replace(placeholder, device_id="unverified:" + device_pub(1))
    current = record(2, uid=2, dev_id=7)
    bindings = [KidBinding(device_pub(1), device_id(7)), KidBinding(device_pub(2), device_id(7))]
    result = dedupe([placeholder, current], [], CUR, bindings)
    assert result.eligible == {device_pub(2)}
    assert result.reasons[device_pub(1)] == (RejectReason.BAD_CHAIN, RejectReason.STALE_BUNDLE)
    assert kid_conflicts([placeholder, current], bindings) == (frozenset(), frozenset())


@settings(max_examples=150)
@given(st.data())
def test_dedupe_is_permutation_invariant(data: st.DataObject) -> None:
    devices = data.draw(device_records(max_devices=9))
    commits = data.draw(commits_for(devices))
    bindings = [KidBinding(d.device_pub, device_id(42)) for d in devices[:1]] if data.draw(st.booleans()) else []
    expected = dedupe(devices, commits, CUR, bindings)
    again = dedupe(
        data.draw(st.permutations(list(devices))), data.draw(st.permutations(list(commits))), CUR,
        data.draw(st.permutations(bindings)),
    )
    assert again == expected


@settings(max_examples=150)
@given(st.data())
def test_at_most_one_device_per_device_id(data: st.DataObject) -> None:
    devices = data.draw(device_records(max_devices=9))
    result = dedupe(devices, data.draw(commits_for(devices)), CUR)
    kept_ids = [d.device_id for d in devices if d.device_pub in result.eligible]
    assert len(kept_ids) == len(set(kept_ids))
    for d in devices:
        assert (d.device_pub in result.eligible) == (result.reasons[d.device_pub] == ())
        if d.device_pub in result.eligible:
            assert not d.reasons and {CUR - 1, CUR} & d.verified_attest_periods
