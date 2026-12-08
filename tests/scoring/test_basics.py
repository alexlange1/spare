"""Exact helpers, reliability and demand weights."""

from __future__ import annotations

from fractions import Fraction

import pytest
from hypothesis import given
from hypothesis import strategies as st

from spare.config import Economics
from spare.protocol.ledger import DemandStat
from spare.scoring import demand_weight, demand_weights, reliability_by_device_id, reliability_score, to_fraction
from spare.scoring.demand import distinct_renters_lower_bound, weight_of
from spare.scoring.exact import ratio
from spare.scoring.reliability import pooled_reliability, prior_reliability, reliability_for, usage_gate_open

from .builders import ECON, device_id, jobs

# --- exact --------------------------------------------------------------------------------------------------


def test_to_fraction_uses_shortest_decimal() -> None:
    assert to_fraction(0.95) == Fraction(19, 20)
    assert to_fraction(0.8) == Fraction(4, 5)
    assert to_fraction(9.0) == 9
    assert to_fraction(3) == 3
    assert to_fraction(Fraction(1, 3)) == Fraction(1, 3)


@pytest.mark.parametrize("bad", [float("nan"), float("inf")])
def test_to_fraction_rejects_non_finite(bad: float) -> None:
    with pytest.raises(ValueError):
        to_fraction(bad)


@pytest.mark.parametrize("bad", [True, "0.5", None])
def test_to_fraction_rejects_non_numbers(bad: object) -> None:
    with pytest.raises(TypeError):
        to_fraction(bad)  # type: ignore[arg-type]


@given(st.floats(min_value=-1e12, max_value=1e12, allow_nan=False))
def test_to_fraction_round_trips_through_float(x: float) -> None:
    assert float(to_fraction(x)) == x


def test_ratio_zero_denominator() -> None:
    assert ratio(5, 0) == 0
    assert ratio(1, 4) == Fraction(1, 4)


# --- reliability --------------------------------------------------------------------------------------------


def test_reliability_worked_examples() -> None:
    table = reliability_by_device_id(jobs(1, [True]) + jobs(2, [True, False]) + jobs(3, [False] * 3), ECON)
    assert table[device_id(1)].r == Fraction(10, 11)  # (1+9)/(1+10)
    assert table[device_id(2)].r == Fraction(10, 12)
    assert table[device_id(3)].r == Fraction(9, 13)
    assert (table[device_id(2)].passed, table[device_id(2)].total) == (1, 2)


def test_prior_and_gate() -> None:
    prior = prior_reliability(ECON)
    assert prior.r == Fraction(9, 10)
    assert not usage_gate_open(prior, ECON), "the prior alone never opens usage: one passed job is required"
    one_pass = reliability_by_device_id(jobs(1, [True]), ECON)[device_id(1)]
    assert usage_gate_open(one_pass, ECON)
    mixed = reliability_by_device_id(jobs(1, [True, False]), ECON)[device_id(1)]
    assert not usage_gate_open(mixed, ECON), "5/6 < 0.9"
    assert reliability_for(device_id(7), {}, ECON) == prior


def test_gate_is_inclusive_at_threshold() -> None:
    econ = Economics(min_passes_for_usage=0)
    assert usage_gate_open(prior_reliability(econ), econ), "r == 0.9 exactly passes r >= gate"


def test_pooled_reliability() -> None:
    table = reliability_by_device_id(jobs(1, [True, True]) + jobs(2, [False]), ECON)
    pooled = pooled_reliability(table.values(), ECON)
    assert (pooled.passed, pooled.total, pooled.r) == (2, 3, Fraction(11, 13))


def test_reliability_score_rejects_bad_counts() -> None:
    with pytest.raises(ValueError):
        reliability_score(3, 2, Fraction(9), Fraction(1))


@given(st.integers(0, 200), st.integers(0, 200))
def test_reliability_bounded_and_monotone(passed: int, failed: int) -> None:
    a, b = Fraction(9), Fraction(1)
    r = reliability_score(passed, passed + failed, a, b)
    assert 0 < r < 1
    assert reliability_score(passed + 1, passed + failed + 1, a, b) >= r, "a pass never lowers r"
    assert reliability_score(passed, passed + failed + 1, a, b) < r, "a failure always lowers r"


# --- demand -------------------------------------------------------------------------------------------------


def stat(served: int, unmet: int) -> DemandStat:
    return DemandStat(served_renters=served, unmet_renters=unmet)


def test_demand_weight_worked_example() -> None:
    # Largest single period has 3 distinct renters -> gate passes; 3 served + 2 unmet renter-periods.
    assert demand_weight([stat(2, 1), stat(1, 1)], ECON) == Fraction(6, 5)  # 1 + 0.5 * 2/5
    assert demand_weight([stat(0, 3)], ECON) == Fraction(3, 2)
    assert demand_weight([stat(3, 0)], ECON) == 1


def test_demand_weight_needs_min_distinct_renters() -> None:
    # Many renter-periods but never three renters in one period: cannot prove three distinct renters.
    assert demand_weight([stat(1, 1)] * 50, ECON) == 1
    assert demand_weight([], ECON) == 1
    assert distinct_renters_lower_bound([stat(1, 1), stat(0, 2), stat(2, 2)]) == 4


def test_demand_weights_table_and_default() -> None:
    table = demand_weights({"pixel-9": (stat(0, 3),), "pixel-8a": (stat(1, 0),)}, ECON)
    assert list(table) == ["pixel-8a", "pixel-9"]
    assert weight_of("pixel-9", table) == Fraction(3, 2)
    assert weight_of("galaxy-s24", table) == 1


STATS = st.lists(st.builds(stat, st.integers(0, 50), st.integers(0, 50)), max_size=30)


@given(STATS, st.integers(1, 10), st.sampled_from([1.0, 1.5, 2.0, 3.0]))
def test_demand_weight_bounds(stats: list[DemandStat], min_renters: int, dw_max: float) -> None:
    econ = Economics(demand_min_renters=min_renters, demand_weight_max=dw_max)
    dw = demand_weight(stats, econ)
    assert 1 <= dw <= to_fraction(dw_max)


@given(
    st.lists(st.sampled_from([(0, 0), (1, 0), (0, 1)]), max_size=200),
    st.integers(2, 10),
    st.sampled_from([1.5, 2.0, 3.0]),
)
def test_one_renter_cannot_move_demand_weight(activity: list[tuple[int, int]], min_renters: int, dw_max: float) -> None:
    """A single renter counts at most once per class per period, so however often it asks (served or unmet,
    in however many periods) the class stays below the distinct-renter gate and dw stays 1."""
    econ = Economics(demand_min_renters=min_renters, demand_weight_max=dw_max)
    assert demand_weight([stat(s, u) for s, u in activity], econ) == 1


@given(STATS, st.integers(0, 50))
def test_more_unmet_never_lowers_weight_once_gated_in(stats: list[DemandStat], extra: int) -> None:
    base = [stat(3, 0), *stats]
    assert demand_weight([*base, stat(0, extra)], ECON) >= demand_weight(base, ECON)
