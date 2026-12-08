"""Combine usage and availability into one weight vector (docs/ARCHITECTURE.md §10.8, decision D2).

``w_m = A_m / E + (1 − u_eff) × V_m / ΣV`` with ``u_eff = ΣA / E``. If ``ΣV = 0`` while some devices are
eligible, ``1 − u_eff`` is spread evenly over the eligible devices. If nothing is eligible no weights are
set. Usage is never normalized up: ``A / E`` is used as is.

Eligibility floor: every miner with an eligible device gets at least :data:`ELIGIBILITY_FLOOR` before
the vector is renormalized, so an honest miner earning nothing yet keeps a non-zero u16 weight and is not
pruned. The chain quantizes ``round(w / max(w) × 65535)``; since ``max(w) <= 1`` a weight of at least
``1/65535`` before renormalization (which keeps ratios) always survives. Renormalizing after the floor
only ever scales usage *down*.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from fractions import Fraction

from .exact import ONE, ZERO, ratio

U16_MAX = 65535
ELIGIBILITY_FLOOR = Fraction(1, U16_MAX)


@dataclass(frozen=True)
class WeightResult:
    """Exact weights (summing to 1) or None, plus the usage share and availability fractions."""

    weights: Mapping[int, Fraction] | None
    u_eff: Fraction
    availability_frac: Mapping[int, Fraction]


def usage_share(alloc_rao: Mapping[int, Fraction], emission_rao: int) -> Fraction:
    """``u_eff = ΣA / E`` (zero when there is no emission)."""
    return ratio(sum(alloc_rao.values(), ZERO), emission_rao)


def availability_fractions(
    availability: Mapping[int, Fraction], eligible_devices: Mapping[int, int]
) -> dict[int, Fraction]:
    """``V_m / ΣV``, or each miner's share of eligible devices when ``ΣV = 0``."""
    total_v = sum(availability.values(), ZERO)
    if total_v > 0:
        return {uid: v / total_v for uid, v in sorted(availability.items()) if v > 0}
    total_devices = sum(eligible_devices.values())
    return {uid: Fraction(n, total_devices) for uid, n in sorted(eligible_devices.items()) if n > 0}


def combine_weights(
    alloc_rao: Mapping[int, Fraction],
    emission_rao: int,
    availability: Mapping[int, Fraction],
    eligible_devices: Mapping[int, int],
) -> WeightResult:
    """Build the exact weight vector.

    Args:
        alloc_rao: usage allocation ``A_m`` per uid.
        emission_rao: miner emission ``E`` over the window.
        availability: availability score ``V_m`` per uid.
        eligible_devices: number of eligible devices per uid (miners without one may be absent).
    """
    u_eff = usage_share(alloc_rao, emission_rao) if emission_rao > 0 else ZERO
    eligible = {uid: n for uid, n in sorted(eligible_devices.items()) if n > 0}
    if not eligible:
        return WeightResult(weights=None, u_eff=u_eff, availability_frac={})

    avail_frac = availability_fractions(availability, eligible)
    raw: dict[int, Fraction] = {}
    for uid in sorted(set(alloc_rao) | set(avail_frac) | set(eligible)):
        usage = ratio(alloc_rao.get(uid, ZERO), emission_rao)
        raw[uid] = usage + (ONE - u_eff) * avail_frac.get(uid, ZERO)
    floored = {uid: max(w, ELIGIBILITY_FLOOR) if uid in eligible else w for uid, w in raw.items()}
    total = sum(floored.values(), ZERO)
    weights = {uid: w / total for uid, w in floored.items() if w > 0}
    return WeightResult(weights=weights, u_eff=u_eff, availability_frac=avail_frac)


def to_float_weights(weights: Mapping[int, Fraction]) -> dict[int, float]:
    """Float weights for ``set_weights``, sorted by uid."""
    return {uid: float(w) for uid, w in sorted(weights.items())}
