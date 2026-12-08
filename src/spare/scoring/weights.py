"""Combine usage and availability into one weight vector (docs/ARCHITECTURE.md §10.8, decision D2).

``w_m = A_m / E + (1 − u_eff) × V_m / ΣV`` with ``u_eff = ΣA / E``. If ``ΣV = 0`` while some devices are
eligible, ``1 − u_eff`` is spread evenly over the eligible devices. If nothing is eligible no weights are
set. Usage is never normalized up: ``A / E`` is used as is.

Refund debts: a miner that owes usage pay for refunds beyond its revenue (``D_m``, rao) loses ``D_m / E`` of its
weight, from its usage weight first (the reported ``u_eff`` shrinks accordingly) and then from its availability
weight. Everything it loses goes to the availability weight of the miners that owe nothing, in proportion to
theirs, so the vector still sums to 1 without scaling anyone's usage up. A debt beyond the miner's whole weight is
forgiven.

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
    debts_rao: Mapping[int, Fraction] | None = None,
) -> WeightResult:
    """Build the exact weight vector.

    Args:
        alloc_rao: usage allocation ``A_m`` per uid.
        emission_rao: miner emission ``E`` over the window.
        availability: availability score ``V_m`` per uid.
        eligible_devices: number of eligible devices per uid (miners without one may be absent).
        debts_rao: usage pay ``D_m`` a uid owes for refunds beyond its revenue (see the module docstring).
    """
    eligible = {uid: n for uid, n in sorted(eligible_devices.items()) if n > 0}
    usage = {uid: ratio(a, emission_rao) for uid, a in sorted(alloc_rao.items())}
    pool = ONE - sum(usage.values(), ZERO)  # the availability share before any debt
    dues = {uid: ratio(d, emission_rao) for uid, d in sorted((debts_rao or {}).items()) if d > 0}
    freed = ZERO
    for uid, due in dues.items():  # usage weight first
        paid = min(usage.get(uid, ZERO), due)
        if paid:
            usage[uid] -= paid
            dues[uid] -= paid
            freed += paid
    u_eff = sum(usage.values(), ZERO)  # ΣA / E after debts (zero without emission)
    if not eligible:
        return WeightResult(weights=None, u_eff=u_eff, availability_frac={})

    avail_frac = availability_fractions(availability, eligible)
    avail = _settle(dues, freed, {uid: pool * frac for uid, frac in avail_frac.items()})
    raw: dict[int, Fraction] = {}
    for uid in sorted(set(usage) | set(avail) | set(eligible)):
        raw[uid] = usage.get(uid, ZERO) + avail.get(uid, ZERO)
    floored = {uid: max(w, ELIGIBILITY_FLOOR) if uid in eligible else w for uid, w in raw.items()}
    total = sum(floored.values(), ZERO)
    weights = {uid: w / total for uid, w in floored.items() if w > 0}
    return WeightResult(weights=weights, u_eff=u_eff, availability_frac=avail_frac)


def _settle(dues: Mapping[int, Fraction], freed: Fraction, avail: dict[int, Fraction]) -> dict[int, Fraction]:
    """Take what each debtor still owes from its availability weight, then give everything freed (``freed`` from
    usage plus this) to the availability of the uids that owe nothing, in proportion to it. If nobody can take
    it, the final normalization spreads it."""
    for uid, due in dues.items():
        taken = min(avail.get(uid, ZERO), due)
        if taken:
            avail[uid] -= taken
            freed += taken
    takers = {uid: a for uid, a in avail.items() if a > 0 and uid not in dues}
    total = sum(takers.values(), ZERO)
    if freed and total:
        for uid, a in takers.items():
            avail[uid] += freed * a / total
    return avail


def to_float_weights(weights: Mapping[int, Fraction]) -> dict[int, float]:
    """Float weights for ``set_weights``, sorted by uid."""
    return {uid: float(w) for uid, w in sorted(weights.items())}
