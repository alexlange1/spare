"""Reliability per phone from this validator's hidden jobs and the gateway's real leases (docs/ARCHITECTURE.md
§10.2-3).

Hidden jobs are authoritative and real leases may only lower reliability (lead decision J.1):
``r = min(r_hidden, r_real)`` with ``r_hidden = (hidden_passed + a) / (hidden_total + a + b)`` (the Beta prior
``a = 9, b = 1``) and ``r_real = (real_ok + a + b) / (real_total + a + b)``, which is 1 without real leases and below
1 with every failed one. Successful real leases therefore never lift ``r`` above the hidden-job estimate, so renting
one's own phone cannot drown failed hidden jobs; failing ordinary renters still costs reliability. A counted success
does win back part of what failed real leases took (``r_real`` rises with ``real_ok``), so the gateway counts few of
them: ``real_total`` is the available sets' ``leases`` over the window's GOOD periods, which hold every failure
(``provisioning_failed``, ``host_error``, ``device_lost``) and, of the other leases, only those that billed at least
one receipt interval and were allocated by filter, once per renter, phone and period (lead decision R4 E2);
``real_ok`` is ``leases - failures``. Everything is keyed by ``device_id``, so a phone's record follows it across
hotkeys. Usage pay needs ``r >= gate`` and at least ``min_passes_for_usage`` passed hidden jobs.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from fractions import Fraction

from ..config import Economics
from .exact import ZERO, to_fraction
from .inputs import HiddenJobResult


@dataclass(frozen=True)
class Reliability:
    """Hidden-job and real-lease tallies and the smoothed reliability of one ``device_id``."""

    passed: int  # hidden jobs passed
    total: int  # hidden jobs
    r: Fraction
    real_ok: int = 0
    real_total: int = 0


def reliability_score(passed: int, total: int, prior_a: Fraction, prior_b: Fraction) -> Fraction:
    """``(passed + a) / (total + a + b)``; equals the prior mean ``a / (a + b)`` with no jobs."""
    if not 0 <= passed <= total:
        raise ValueError(f"need 0 <= passed <= total, got {passed}/{total}")
    return (passed + prior_a) / (total + prior_a + prior_b)


def _reliability(passed: int, total: int, real_ok: int, real_total: int, economics: Economics) -> Reliability:
    a, b = to_fraction(economics.reliability_prior_a), to_fraction(economics.reliability_prior_b)
    r_hidden = reliability_score(passed, total, a, b)
    r_real = reliability_score(real_ok, real_total, a + b, ZERO)  # 1 without real leases, lower with each failure
    return Reliability(passed, total, min(r_hidden, r_real), real_ok, real_total)


def prior_reliability(economics: Economics) -> Reliability:
    """Reliability of a phone with no hidden jobs or real leases yet."""
    return _reliability(0, 0, 0, 0, economics)


def reliability_by_device_id(jobs: Iterable[HiddenJobResult], economics: Economics,
                             real: Mapping[str, tuple[int, int]] | None = None) -> dict[str, Reliability]:
    """Tally hidden jobs and real leases (``real``: ``device_id → (ok, total)``) per ``device_id``. Devices with
    neither are absent; use :func:`reliability_for`."""
    passed: dict[str, int] = defaultdict(int)
    total: dict[str, int] = defaultdict(int)
    for job in jobs:
        total[job.device_id] += 1
        passed[job.device_id] += int(job.passed)
    real = real or {}
    return {device_id: _reliability(passed.get(device_id, 0), total.get(device_id, 0), *real.get(device_id, (0, 0)),
                                    economics)
            for device_id in sorted(set(total) | set(real))}


def reliability_for(device_id: str, table: Mapping[str, Reliability], economics: Economics) -> Reliability:
    """The device's reliability, or the prior when it has no hidden jobs or real leases."""
    return table.get(device_id) or prior_reliability(economics)


def pooled_reliability(records: Iterable[Reliability], economics: Economics) -> Reliability:
    """One reliability over several phones' pooled tallies (for a miner's status row)."""
    passed = total = real_ok = real_total = 0
    for rec in records:
        passed += rec.passed
        total += rec.total
        real_ok += rec.real_ok
        real_total += rec.real_total
    return _reliability(passed, total, real_ok, real_total, economics)


def usage_gate_open(rel: Reliability, economics: Economics) -> bool:
    """True if the phone may earn usage pay: ``r >= gate`` and enough passed hidden jobs."""
    return rel.r >= to_fraction(economics.reliability_gate) and rel.passed >= economics.min_passes_for_usage
