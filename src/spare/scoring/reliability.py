"""Reliability per phone from this validator's hidden jobs (docs/ARCHITECTURE.md §10.2-3).

``r = (passed + a) / (total + a + b)`` with the Beta prior ``a = 9, b = 1``, keyed by ``device_id`` so a
phone's record follows it across hotkeys. Usage pay needs ``r >= gate`` and at least
``min_passes_for_usage`` passed jobs.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from fractions import Fraction

from ..config import Economics
from .exact import to_fraction
from .inputs import HiddenJobResult


@dataclass(frozen=True)
class Reliability:
    """Hidden-job tally and the smoothed reliability of one ``device_id``."""

    passed: int
    total: int
    r: Fraction


def reliability_score(passed: int, total: int, prior_a: Fraction, prior_b: Fraction) -> Fraction:
    """``(passed + a) / (total + a + b)``; equals the prior mean ``a / (a + b)`` with no jobs."""
    if not 0 <= passed <= total:
        raise ValueError(f"need 0 <= passed <= total, got {passed}/{total}")
    return (passed + prior_a) / (total + prior_a + prior_b)


def prior_reliability(economics: Economics) -> Reliability:
    """Reliability of a phone with no hidden jobs yet."""
    a, b = to_fraction(economics.reliability_prior_a), to_fraction(economics.reliability_prior_b)
    return Reliability(passed=0, total=0, r=reliability_score(0, 0, a, b))


def reliability_by_device_id(jobs: Iterable[HiddenJobResult], economics: Economics) -> dict[str, Reliability]:
    """Tally hidden jobs per ``device_id``. Devices without jobs are absent; use :func:`reliability_for`."""
    a, b = to_fraction(economics.reliability_prior_a), to_fraction(economics.reliability_prior_b)
    passed: dict[str, int] = defaultdict(int)
    total: dict[str, int] = defaultdict(int)
    for job in jobs:
        total[job.device_id] += 1
        passed[job.device_id] += int(job.passed)
    return {
        device_id: Reliability(passed[device_id], total[device_id], reliability_score(passed[device_id],
                                                                                        total[device_id], a, b))
        for device_id in sorted(total)
    }


def reliability_for(device_id: str, table: Mapping[str, Reliability], economics: Economics) -> Reliability:
    """The device's reliability, or the prior when it has no hidden jobs."""
    return table.get(device_id) or prior_reliability(economics)


def pooled_reliability(records: Iterable[Reliability], economics: Economics) -> Reliability:
    """One reliability over several phones' pooled tallies (for a miner's status row)."""
    passed = total = 0
    for rec in records:
        passed += rec.passed
        total += rec.total
    a, b = to_fraction(economics.reliability_prior_a), to_fraction(economics.reliability_prior_b)
    return Reliability(passed, total, reliability_score(passed, total, a, b))


def usage_gate_open(rel: Reliability, economics: Economics) -> bool:
    """True if the phone may earn usage pay: ``r >= gate`` and enough passed hidden jobs."""
    return rel.r >= to_fraction(economics.reliability_gate) and rel.passed >= economics.min_passes_for_usage
