"""Demand weights per demand class (docs/ARCHITECTURE.md §10.9).

``dw = 1 + (dw_max - 1) × unmet / (served + unmet)`` over the demand window, from the gateway's
:class:`~spare.protocol.ledger.DemandStat` (distinct renter pseudonyms per demand class).

What the validator passes as ``ScoringInputs.demand`` (build it with :func:`window_demand` from the GOOD
period headers of the demand window, ``Timing.demand_window_periods``):

* **Preferred: one window-level stat per class.** Every header carries ``demand_window``, the distinct
  renters per class over the demand window ending with that period. When the latest GOOD header has a
  non-empty ``demand_window``, pass ``{class: (stat,)}`` from it alone. Then ``served + unmet`` counts
  distinct renters exactly and the ``demand_min_renters`` gate below is exact as well.
* **Fallback: the per-period stats.** Without a window stat, pass every GOOD header's per-period
  ``demand`` in the window, ``{class: (stat_p1, stat_p2, ...)}``. Their sum counts renter-periods, not
  distinct renters, so a single renter active in many periods would look like many. The gate therefore
  uses the largest single-period count ``max_p(served_p + unmet_p)``: a lower bound on distinct renters
  that one renter can never push above 1, however often it asks.

Classes below the gate get ``dw = 1``. Both forms go through the same formula, so a one-element tuple
needs no special case.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from fractions import Fraction

from ..config import Economics
from ..protocol.ledger import DemandStat, PeriodHeader
from .exact import ONE, to_fraction


def distinct_renters_lower_bound(stats: Iterable[DemandStat]) -> int:
    """Largest per-period count of distinct renters; never more than the true distinct count."""
    return max((s.served_renters + s.unmet_renters for s in stats), default=0)


def demand_weight(stats: Iterable[DemandStat], economics: Economics) -> Fraction:
    """Demand weight of one class from its per-period stats over the demand window."""
    stats = tuple(stats)
    if distinct_renters_lower_bound(stats) < economics.demand_min_renters:
        return ONE
    served = sum(s.served_renters for s in stats)
    unmet = sum(s.unmet_renters for s in stats)
    dw_max = to_fraction(economics.demand_weight_max)
    return ONE + (dw_max - ONE) * Fraction(unmet, served + unmet)


def demand_weights(demand: Mapping[str, Iterable[DemandStat]], economics: Economics) -> dict[str, Fraction]:
    """``demand class → dw`` for every class with stats. Missing classes have weight 1."""
    return {cls: demand_weight(demand[cls], economics) for cls in sorted(demand)}


def weight_of(demand_class: str, table: Mapping[str, Fraction]) -> Fraction:
    """The class's demand weight, 1 if the class has no stats."""
    return table.get(demand_class, ONE)


def window_demand(headers: Iterable[PeriodHeader]) -> dict[str, tuple[DemandStat, ...]]:
    """``ScoringInputs.demand`` from the GOOD period headers of the demand window (see the module docstring).

    Uses the latest header's ``demand_window`` when it has one; otherwise every header's per-period
    ``demand``, ordered by period. Pass only headers whose period verdict is ``GOOD``.

    Raises:
        ValueError: two headers for the same period.
    """
    by_period: dict[int, PeriodHeader] = {}
    for header in headers:
        if header.period in by_period:
            raise ValueError(f"two headers for period {header.period}")
        by_period[header.period] = header
    if not by_period:
        return {}
    latest = by_period[max(by_period)]
    if latest.demand_window:
        return {cls: (latest.demand_window[cls],) for cls in sorted(latest.demand_window)}
    stats: dict[str, list[DemandStat]] = {}
    for period in sorted(by_period):
        for cls, stat in by_period[period].demand.items():
            stats.setdefault(cls, []).append(stat)
    return {cls: tuple(stats[cls]) for cls in sorted(stats)}
