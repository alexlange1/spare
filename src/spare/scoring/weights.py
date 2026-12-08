"""Combine usage and availability into one weight vector (docs/ARCHITECTURE.md §10.8, decision D2).

``w_m = A_m / E + (1 − u_eff) × V_m / ΣV`` with ``u_eff = ΣA / E``. If ``ΣV = 0`` while some devices are
eligible, ``1 − u_eff`` is spread evenly over the eligible devices. If nothing is eligible no weights are
set. Usage is never normalized up: ``A / E`` is used as is.

Refund debts: a miner that owes usage pay for refunds (``D_m``, rao) loses ``D_m / E`` of its weight, from its usage
weight first (the reported ``u_eff`` shrinks accordingly) and then from its availability weight. A debt names two
uids (:data:`~spare.scoring.refunds.Debtor`): the one charged first, and the one charged what the first one's whole
weight cannot absorb (the holder of the refunded phone, when that is another uid). Every uid pays the debts it is
charged first, its weight spread over them in proportion, before it pays anything passed on to it. Everything the
debtors lose goes to the availability weight of the miners no debt names, in proportion to theirs, so the vector still
sums to 1 without scaling anyone's usage up. What neither uid's weight can absorb is forgiven.

Eligibility floor: every miner with an eligible device gets at least :data:`ELIGIBILITY_FLOOR` before
the vector is renormalized, so an honest miner earning nothing yet keeps a non-zero u16 weight and is not
pruned. The chain quantizes ``round(w / max(w) × 65535)``; since ``max(w) <= 1`` a weight of at least
``1/65535`` before renormalization (which keeps ratios) always survives. Renormalizing after the floor
only ever scales usage *down*.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from fractions import Fraction

from .exact import ONE, ZERO, ratio
from .refunds import Debtor

U16_MAX = 65535
ELIGIBILITY_FLOOR = Fraction(1, U16_MAX)


@dataclass(frozen=True)
class WeightResult:
    """Exact weights (summing to 1) or None, plus the usage share and availability fractions. ``passed`` is, per debt
    that names a second uid, the share of it (above 0, up to 1) the first uid's weight could not absorb, which the
    second one is charged."""

    weights: Mapping[int, Fraction] | None
    u_eff: Fraction
    availability_frac: Mapping[int, Fraction]
    passed: Mapping[Debtor, Fraction] = field(default_factory=dict)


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
    debts_rao: Mapping[Debtor, Fraction] | None = None,
) -> WeightResult:
    """Build the exact weight vector.

    Args:
        alloc_rao: usage allocation ``A_m`` per uid.
        emission_rao: miner emission ``E`` over the window.
        availability: availability score ``V_m`` per uid.
        eligible_devices: number of eligible devices per uid (miners without one may be absent).
        debts_rao: usage pay ``D`` owed for refunds, per (uid charged first, uid charged the rest); see the module
            docstring.
    """
    eligible = {uid: n for uid, n in sorted(eligible_devices.items()) if n > 0}
    usage = {uid: ratio(a, emission_rao) for uid, a in sorted(alloc_rao.items())}
    pool = ONE - sum(usage.values(), ZERO)  # the availability share before any debt
    avail_frac = availability_fractions(availability, eligible) if eligible else {}
    avail = {uid: pool * frac for uid, frac in avail_frac.items()}
    dues = {key: due for key, d in sorted((debts_rao or {}).items()) if (due := ratio(d, emission_rao)) > 0}
    passed, freed = _collect(dues, usage, avail)
    u_eff = sum(usage.values(), ZERO)  # ΣA / E after debts (zero without emission)
    if not eligible:
        return WeightResult(weights=None, u_eff=u_eff, availability_frac={}, passed=passed)

    _hand_out(freed, avail, liable={uid for key in dues for uid in key})
    raw: dict[int, Fraction] = {}
    for uid in sorted(set(usage) | set(avail) | set(eligible)):
        raw[uid] = usage.get(uid, ZERO) + avail.get(uid, ZERO)
    floored = {uid: max(w, ELIGIBILITY_FLOOR) if uid in eligible else w for uid, w in raw.items()}
    total = sum(floored.values(), ZERO)
    weights = {uid: w / total for uid, w in floored.items() if w > 0}
    return WeightResult(weights=weights, u_eff=u_eff, availability_frac=avail_frac, passed=passed)


def _collect(dues: Mapping[Debtor, Fraction], usage: dict[int, Fraction], avail: dict[int, Fraction]
             ) -> tuple[dict[Debtor, Fraction], Fraction]:
    """Take the dues from the debtors' weights: all that every uid is charged first, then what was passed on. Returns
    the share of each due passed on to its second uid, and the weight freed."""
    owed: dict[int, Fraction] = defaultdict(Fraction)
    for (uid, _), due in dues.items():
        owed[uid] += due
    freed = ZERO
    unpaid: dict[int, Fraction] = {}  # the share of what a uid is charged first that its weight could not absorb
    for uid, total in owed.items():
        taken = _take(uid, total, usage, avail)
        freed += taken
        unpaid[uid] = ONE - taken / total
    passed = {(uid, other): unpaid[uid] for uid, other in dues if other != uid and unpaid[uid] > 0}
    for key, share in passed.items():
        freed += _take(key[1], share * dues[key], usage, avail)
    return passed, freed


def _take(uid: int, due: Fraction, usage: dict[int, Fraction], avail: dict[int, Fraction]) -> Fraction:
    """Take up to ``due`` from the uid's weight, usage weight first, then availability. Returns what was taken."""
    taken = ZERO
    for part in (usage, avail):
        cut = min(part.get(uid, ZERO), due - taken)
        if cut:
            part[uid] -= cut
            taken += cut
    return taken


def _hand_out(freed: Fraction, avail: dict[int, Fraction], liable: set[int]) -> None:
    """Give the weight the debtors lost to the availability of the uids no debt names (``liable``: those it does, a
    refunded phone's holder included, so parking the phone on another hotkey wins nothing back), in proportion to it.
    If nobody can take it, the final normalization spreads it."""
    takers = {uid: a for uid, a in avail.items() if a > 0 and uid not in liable}
    total = sum(takers.values(), ZERO)
    if freed and total:
        for uid, a in takers.items():
            avail[uid] += freed * a / total


def to_float_weights(weights: Mapping[int, Fraction]) -> dict[int, float]:
    """Float weights for ``set_weights``, sorted by uid."""
    return {uid: float(w) for uid, w in sorted(weights.items())}
