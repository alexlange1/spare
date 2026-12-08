"""Eligibility, keeper selection and KID_CONFLICT."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import replace

from hypothesis import given, settings
from hypothesis import strategies as st

from spare.protocol.status import RejectReason
from spare.scoring import DeviceSetCommit, KidBinding, commitment_run, dedupe, kid_conflicts
from spare.scoring.dedupe import _commit_index

from .builders import CUR, commits_for, device_id, device_pub, device_records, hotkey, kid_bindings_for, record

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


def binding(pub: int, dev_id: int, period: int) -> KidBinding:
    return KidBinding(device_pub(pub), device_id(dev_id), period)


def test_a_kid_bound_to_two_device_ids_is_rejected() -> None:
    # device_pub 1 attested device_id 1, later device_id 2: rejected, whatever else holds.
    kid = record(1, uid=1, dev_id=2)
    bystander = record(3, uid=3, dev_id=3)
    bindings = [binding(1, 1, CUR - 2), binding(1, 2, CUR), binding(3, 3, CUR)]
    result = dedupe([kid, bystander], [], CUR, bindings)
    assert result.eligible == {device_pub(3)}
    assert result.reasons[device_pub(1)] == (RejectReason.KID_CONFLICT,)


def test_a_keybox_kid_cannot_take_the_device_id_of_a_phone_that_attested_it_first() -> None:
    """DT2-3: one software K_id from a leaked keybox attests its own serial, then a victim's; every phone carrying
    either device_id used to be rejected, at every validator. The victim, bound to its device_id before, stays."""
    victim = record(1, uid=1, dev_id=7)
    keybox = record(9, uid=9, dev_id=7)  # its newest verdict carries the victim's serial
    bindings = [binding(1, 7, p) for p in range(CUR - 3, CUR + 1)] + [binding(9, 99, CUR - 1), binding(9, 7, CUR)]
    result = dedupe([victim, keybox], [], CUR, bindings)
    assert result.eligible == {device_pub(1)}
    assert result.reasons[device_pub(9)] == (RejectReason.KID_CONFLICT,)


def test_a_phone_newer_than_the_conflicting_binding_or_without_one_of_its_own_is_rejected() -> None:
    # K_id 1 was bound to device_id 5 (CUR - 3), then to 6 (CUR - 1). Phone 2 shows device_id 5 only from CUR on:
    # newer, rejected. Phone 3 carries device_id 6 without a binding of its own: rejected. Phone 4 showed device_id 6
    # at CUR - 1 like the K_id: not newer, so the keeper rule decides (it is the only candidate left).
    kid = record(1, uid=1, dev_id=6)
    newer = record(2, uid=2, dev_id=5)
    unbound = record(3, uid=3, dev_id=6)
    as_old = record(4, uid=4, dev_id=6)
    bindings = [binding(1, 5, CUR - 3), binding(1, 6, CUR - 1), binding(2, 5, CUR), binding(4, 6, CUR - 1)]
    result = dedupe([kid, newer, unbound, as_old], [], CUR, bindings)
    assert result.eligible == {device_pub(4)}
    for pub in (1, 2, 3):
        assert result.reasons[device_pub(pub)] == (RejectReason.KID_CONFLICT,)


def test_a_binding_backdated_one_period_cannot_take_the_device_id_of_the_phone_that_attested_it_first() -> None:
    """VAL3-2: the victim's first ok bundle is for CUR - 1. A keybox holder who then sees the serial pushes a bundle
    for CUR - 2 (a previous-period bundle still verifies), so its binding is one period older than the victim's. One
    period proves nothing: the victim stays. Two periods cannot be backdated: that phone is rejected."""
    victim = record(1, uid=1, dev_id=7)
    keybox = record(9, uid=9, dev_id=99)
    own = [binding(1, 7, CUR - 1), binding(1, 7, CUR), binding(9, 99, CUR - 1)]
    backdated = [*own, binding(9, 7, CUR - 2)]
    assert kid_conflicts([victim, keybox], backdated) == {device_pub(9)}
    result = dedupe([victim, keybox], [], CUR, backdated)
    assert result.eligible == {device_pub(1)}
    assert result.reasons[device_pub(1)] == ()
    assert kid_conflicts([victim, keybox], [*own, binding(9, 7, CUR - 3)]) == {device_pub(1), device_pub(9)}


def test_kid_conflicts_helper() -> None:
    bindings = [binding(1, 1, CUR - 1), binding(1, 5, CUR)]
    assert kid_conflicts([record(1, uid=1, dev_id=1)], bindings) == {device_pub(1)}
    assert kid_conflicts([record(1, uid=1)], [binding(1, 1, CUR - 1), binding(1, 1, CUR)]) == frozenset()


def test_a_never_verified_placeholder_plants_no_kid_conflict() -> None:
    # The phone re-enrolled: device_pub 1 (old K_id) and device_pub 2 (its K_id now) are both bound to device_id 7.
    # A stranger pushes junk for the abandoned device_pub 1: a record with a placeholder id and no verified period.
    placeholder = record(1, uid=9, periods=frozenset(), reasons=(RejectReason.BAD_CHAIN,))
    placeholder = replace(placeholder, device_id="unverified:" + device_pub(1))
    current = record(2, uid=2, dev_id=7)
    bindings = [binding(1, 7, CUR - 5), binding(2, 7, CUR - 1), binding(2, 7, CUR)]
    result = dedupe([placeholder, current], [], CUR, bindings)
    assert result.eligible == {device_pub(2)}
    assert result.reasons[device_pub(1)] == (RejectReason.BAD_CHAIN, RejectReason.STALE_BUNDLE)
    assert kid_conflicts([placeholder, current], bindings) == frozenset()


@settings(max_examples=200)
@given(st.data())
def test_a_kid_bound_to_two_device_ids_is_never_eligible(data: st.DataObject) -> None:
    devices = data.draw(device_records(max_devices=9))
    bindings = data.draw(kid_bindings_for(devices))
    result = dedupe(devices, data.draw(commits_for(devices)), CUR, bindings)
    ids: dict[str, set[str]] = defaultdict(set)
    for b in bindings:
        ids[b.device_pub].add(b.device_id)
    for d in devices:
        if len(ids[d.device_pub]) > 1:
            assert d.device_pub not in result.eligible
            assert RejectReason.KID_CONFLICT in result.reasons[d.device_pub]


@settings(max_examples=200)
@given(st.data())
def test_no_kid_takes_a_device_id_from_the_phone_that_attested_it_first(data: st.DataObject) -> None:
    """DT2-3, VAL3-2: whatever K_ids attest a phone's serial after the phone first did (keyboxes attest any serial),
    also in a bundle dated one period back, the phone is never KID_CONFLICT and, fresh and alone with its device_id,
    it stays eligible."""
    devices = data.draw(device_records(max_devices=6))
    victim = record(50, uid=1, dev_id=50)
    first = data.draw(st.integers(CUR - 8, CUR - 1))
    bindings = [*data.draw(kid_bindings_for(devices)), *(binding(50, 50, p) for p in range(first, CUR + 1))]
    keyboxes = []
    for k in range(data.draw(st.integers(1, 3))):  # each attests a serial of its own, and the victim's
        dev_id = data.draw(st.sampled_from([50, 60 + k]))  # its newest verdict: either serial
        keyboxes.append(record(60 + k, uid=data.draw(st.integers(0, 3)), dev_id=dev_id))
        bindings += [binding(60 + k, 60 + k, data.draw(st.integers(CUR - 8, CUR))),
                     binding(60 + k, 50, data.draw(st.integers(first - 1, CUR)))]  # backdated one period at most
    phones = (*devices, victim, *keyboxes)
    result = dedupe(data.draw(st.permutations(phones)), data.draw(commits_for(phones)), CUR,
                    data.draw(st.permutations(bindings)))
    assert result.reasons[victim.device_pub] == ()
    assert victim.device_pub in result.eligible
    assert all(RejectReason.KID_CONFLICT in result.reasons[k.device_pub] for k in keyboxes)


@settings(max_examples=150)
@given(st.data())
def test_dedupe_is_permutation_invariant(data: st.DataObject) -> None:
    devices = data.draw(device_records(max_devices=9))
    commits = data.draw(commits_for(devices))
    bindings = list(data.draw(kid_bindings_for(devices)))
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
