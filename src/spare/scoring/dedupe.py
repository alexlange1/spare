"""Device eligibility and duplicate removal (docs/ARCHITECTURE.md §6 "Dedupe", §10.1).

A device counts if it has a verified bundle for the current or previous attestation period, no standing
enforced rejection, no ``KID_CONFLICT``, and it is the keeper of its ``device_id``. The keeper is chosen
deterministically from chain data, never by who was seen first:

1. the longest unbroken run of the miner's ``sd1`` device-set commitments containing the device (each
   period of the run also needs a verified bundle), ending at the current attestation period (or the
   previous one when the current commitment is not written yet);
2. then the earliest block of the commitment that starts that run;
3. then the lowest UID, then the lowest ``device_pub`` (a total order, so ties cannot depend on input order).

``KID_CONFLICT`` (lead decision P, amending D5): the bindings are the ``(device_pub, device_id, attest_period)`` of the
validator's ``ok``, unrevoked verdicts within its history, so a revoked or aged-out verdict binds nothing. A ``K_id``
(one ``device_pub``) bound to two ``device_id`` s is always rejected. A phone carrying one of those ``device_id`` s is
rejected only if its own bindings do not show it (no verified history of its own) or show it first more than one
period after the conflicting ``K_id`` did (a binding can be dated one period back, so one period proves nothing);
otherwise the keeper rule decides among the phones that carry it. So a leaked keybox that attests a victim's serial
cannot take the ``device_id`` from a phone that attested it before. A record that never
verified carries a placeholder ``device_id`` and no binding: anyone can make one appear by pushing junk for an
abandoned ``device_pub``, so it takes no part.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from ..protocol.status import RejectReason
from .inputs import DeviceRecord, DeviceSetCommit, KidBinding

_NO_BLOCK = 2**63  # sorts after any real block number


@dataclass(frozen=True)
class RunInfo:
    """The device's unbroken commitment run ending now: its length and the block that started it."""

    length: int
    start_block: int | None


@dataclass(frozen=True)
class DedupeResult:
    """Which devices count, and why the others do not.

    Attributes:
        eligible: ``device_pub``s that count this window (one per ``device_id``).
        reasons: ``device_pub`` → rejection reasons (empty tuple for eligible devices), sorted.
        runs: ``device_pub`` → its commitment run, for every candidate considered for keeper.
    """

    eligible: frozenset[str]
    reasons: Mapping[str, tuple[RejectReason, ...]]
    runs: Mapping[str, RunInfo]


def kid_conflicts(devices: Iterable[DeviceRecord], bindings: Iterable[KidBinding] = ()) -> frozenset[str]:
    """The ``device_pub`` s rejected with ``KID_CONFLICT`` (see the module docstring): every ``K_id`` the bindings
    bind to two ``device_id`` s, and every other device that carries one of those ``device_id`` s without a binding
    of its own to it at most one period newer than the conflicting ``K_id``'s."""
    first: dict[tuple[str, str], int] = {}  # (device_pub, device_id) -> the earliest attestation period binding them
    for b in bindings:
        key = (b.device_pub, b.device_id)
        first[key] = min(b.attest_period, first.get(key, b.attest_period))
    ids_by_pub: dict[str, set[str]] = defaultdict(set)
    for pub, device_id in first:
        ids_by_pub[pub].add(device_id)
    conflicted = {pub for pub, ids in ids_by_pub.items() if len(ids) > 1}
    claimed: dict[str, int] = {}  # device_id -> the earliest binding of a conflicted K_id to it
    for pub in conflicted:
        for device_id in ids_by_pub[pub]:
            period = first[(pub, device_id)]
            claimed[device_id] = min(period, claimed.get(device_id, period))
    rejected = set(conflicted)
    for d in devices:
        if d.device_pub not in conflicted and d.device_id in claimed:
            own = first.get((d.device_pub, d.device_id))
            # a binding can be dated one period back (a previous-period bundle still verifies), so a claim only
            # one period older than the device's own first binding proves nothing
            if own is None or own > claimed[d.device_id] + 1:
                rejected.add(d.device_pub)
    return frozenset(rejected)


def _commit_index(commits: Iterable[DeviceSetCommit]) -> dict[tuple[str, int, str], int]:
    """``(hotkey, attest_period, device_pub)`` → earliest block of a commitment containing it."""
    index: dict[tuple[str, int, str], int] = {}
    for c in commits:
        for pub in c.device_pubs:
            key = (c.miner_hotkey, c.attest_period, pub)
            if key not in index or c.block < index[key]:
                index[key] = c.block
    return index


def commitment_run(
    device: DeviceRecord, commit_index: Mapping[tuple[str, int, str], int], current_attest_period: int
) -> RunInfo:
    """Length and start block of the device's unbroken run of committed, verified periods ending now.

    The run ends at ``current_attest_period`` if that period is covered, else at the previous period
    (the miner may not have written the current commitment yet); otherwise the run is empty.
    """

    def covered(period: int) -> bool:
        return period in device.verified_attest_periods and (
            (device.miner_hotkey, period, device.device_pub) in commit_index
        )

    end = current_attest_period if covered(current_attest_period) else current_attest_period - 1
    if end < 0 or not covered(end):
        return RunInfo(length=0, start_block=None)
    start = end
    while start - 1 >= 0 and covered(start - 1):
        start -= 1
    return RunInfo(length=end - start + 1, start_block=commit_index[(device.miner_hotkey, start, device.device_pub)])


def keeper_key(device: DeviceRecord, run: RunInfo) -> tuple[int, int, int, str]:
    """Sort key; the smallest key keeps the ``device_id``."""
    start = run.start_block if run.start_block is not None else _NO_BLOCK
    return (-run.length, start, device.uid, device.device_pub)


def has_fresh_bundle(device: DeviceRecord, current_attest_period: int) -> bool:
    """A verified bundle exists for the current or the previous attestation period."""
    return bool({current_attest_period, current_attest_period - 1} & device.verified_attest_periods)


def _pre_dedupe_reasons(
    device: DeviceRecord, current_attest_period: int, conflicted: frozenset[str]
) -> set[RejectReason]:
    reasons = set(device.reasons)
    if not has_fresh_bundle(device, current_attest_period):
        reasons.add(RejectReason.STALE_BUNDLE)
    if device.device_pub in conflicted:
        reasons.add(RejectReason.KID_CONFLICT)
    return reasons


def dedupe(
    devices: Iterable[DeviceRecord],
    commits: Iterable[DeviceSetCommit],
    current_attest_period: int,
    bindings: Iterable[KidBinding] = (),
) -> DedupeResult:
    """Decide which devices count. The result does not depend on the order of any input."""
    ordered = sorted(devices, key=lambda d: d.device_pub)
    conflicted = kid_conflicts(ordered, bindings)
    index = _commit_index(commits)

    reasons: dict[str, set[RejectReason]] = {}
    candidates: dict[str, list[DeviceRecord]] = defaultdict(list)
    for d in ordered:
        reasons[d.device_pub] = _pre_dedupe_reasons(d, current_attest_period, conflicted)
        if not reasons[d.device_pub]:
            candidates[d.device_id].append(d)

    runs: dict[str, RunInfo] = {}
    eligible: set[str] = set()
    for device_id in sorted(candidates):
        group = candidates[device_id]
        for d in group:
            runs[d.device_pub] = commitment_run(d, index, current_attest_period)
        keeper = min(group, key=lambda d: keeper_key(d, runs[d.device_pub]))
        eligible.add(keeper.device_pub)
        for d in group:
            if d.device_pub != keeper.device_pub:
                reasons[d.device_pub].add(RejectReason.DUPLICATE)

    return DedupeResult(
        eligible=frozenset(eligible),
        reasons={pub: tuple(sorted(rs, key=lambda r: r.value)) for pub, rs in sorted(reasons.items())},
        runs=dict(sorted(runs.items())),
    )
