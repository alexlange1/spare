"""Demand weights per demand class (docs/ARCHITECTURE.md §10.9).

``dw = 1 + (dw_max - 1) × unmet / (served + unmet)`` over the demand window, from the gateway's per-period
:class:`~spare.protocol.ledger.DemandStat` (distinct renter pseudonyms, each renter counted at most once per
class per period).

The window total ``served + unmet`` counts renter-periods, not distinct renters, so a single renter
active in many periods would look like many. The ``demand_min_renters`` gate therefore uses the largest
single-period count ``max_p(served_p + unmet_p)``: a lower bound on distinct renters over the window that
one renter can never push above 1, however often it asks. Classes below the gate get ``dw = 1``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from fractions import Fraction

from ..config import Economics
from ..protocol.ledger import DemandStat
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
