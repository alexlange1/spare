"""Device eligibility and duplicate removal (docs/ARCHITECTURE.md §6 "Dedupe", §10.1).

A device counts if it has a verified bundle for the current or previous attestation period, no standing
enforced rejection, no ``KID_CONFLICT``, and it is the keeper of its ``device_id``. The keeper is chosen
deterministically from chain data, never by who was seen first:

1. the longest unbroken run of the miner's ``sd1`` device-set commitments containing the device (each
   period of the run also needs a verified bundle), ending at the current attestation period (or the
   previous one when the current commitment is not written yet);
2. then the earliest block of the commitment that starts that run;
3. then the lowest UID, then the lowest ``device_pub`` (a total order, so ties cannot depend on input order).

``KID_CONFLICT``: one ``K_id`` (one ``device_pub``) seen with two ``device_id``s. Both identities are
rejected: every device with that ``device_pub`` and every device carrying either ``device_id``. Only verified
records take part: a record that never verified carries a placeholder ``device_id``, and anyone can make one
appear by pushing junk for an abandoned ``device_pub``.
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


def kid_conflicts(
    devices: Iterable[DeviceRecord], bindings: Iterable[KidBinding] = ()
) -> tuple[frozenset[str], frozenset[str]]:
    """Return ``(conflicted device_pubs, device_ids involved in a conflict)``.

    A ``device_pub`` is conflicted when the verified current records (those with a verified attestation period)
    and the historic bindings together pair it with more than one ``device_id``.
    """
    ids_by_pub: dict[str, set[str]] = defaultdict(set)
    for d in devices:
        if d.verified_attest_periods:
            ids_by_pub[d.device_pub].add(d.device_id)
    for b in bindings:
        ids_by_pub[b.device_pub].add(b.device_id)
    bad_pubs = {pub for pub, ids in ids_by_pub.items() if len(ids) > 1}
    bad_ids = {i for pub in bad_pubs for i in ids_by_pub[pub]}
    return frozenset(bad_pubs), frozenset(bad_ids)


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
    device: DeviceRecord, current_attest_period: int, bad_pubs: frozenset[str], bad_ids: frozenset[str]
) -> set[RejectReason]:
    reasons = set(device.reasons)
    if not has_fresh_bundle(device, current_attest_period):
        reasons.add(RejectReason.STALE_BUNDLE)
    if device.device_pub in bad_pubs or device.device_id in bad_ids:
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
    bad_pubs, bad_ids = kid_conflicts(ordered, bindings)
    index = _commit_index(commits)

    reasons: dict[str, set[RejectReason]] = {}
    candidates: dict[str, list[DeviceRecord]] = defaultdict(list)
    for d in ordered:
        reasons[d.device_pub] = _pre_dedupe_reasons(d, current_attest_period, bad_pubs, bad_ids)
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
