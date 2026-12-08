"""Availability scores and the final weight vector."""

from __future__ import annotations

import math
from fractions import Fraction

from hypothesis import given, settings
from hypothesis import strategies as st

from spare.config import Economics
from spare.protocol.status import ProbeOutcome
from spare.scoring import (
    ELIGIBILITY_FLOOR,
    AvailabilityDevice,
    Uptime,
    availability_scores,
    combine_weights,
    device_availability,
    to_float_weights,
    uptime_by_device,
)
from spare.scoring.weights import availability_fractions

from .builders import ECON, device_pub, probes

OK, BAD, TIMEOUT, UNKNOWN = ProbeOutcome.OK, ProbeOutcome.BAD_SIG, ProbeOutcome.TIMEOUT, ProbeOutcome.UNKNOWN


# --- availability -------------------------------------------------------------------------------------------


def test_uptime_counts_only_known_probes_in_available_set() -> None:
    sample = probes(1, [OK, OK, OK, TIMEOUT, UNKNOWN, UNKNOWN]) + probes(1, [OK, OK], available=False, start=10)
    sample += probes(2, [BAD, OK])
    table = uptime_by_device(sample)
    assert table[device_pub(1)] == Uptime(ok=3, total=4)
    assert table[device_pub(2)].fraction == Fraction(1, 2)
    assert device_pub(3) not in table
    assert Uptime(0, 0).fraction == 0


def test_device_availability_worked_example() -> None:
    # uptime 3/4, dw 1.2 capped at class_weight_max 1, r = 10/11, has passed -> 15/22
    seasoned = AvailabilityDevice(uid=1, uptime=Uptime(3, 4), demand_weight=Fraction(6, 5),
                                  reliability=Fraction(10, 11), has_passed_job=True)
    assert device_availability(seasoned, ECON) == Fraction(15, 22)
    # new device: uptime 1/2, r = 9/10, factor 1/2 -> 9/40
    fresh = AvailabilityDevice(uid=2, uptime=Uptime(1, 2), demand_weight=Fraction(1), reliability=Fraction(9, 10),
                               has_passed_job=False)
    assert device_availability(fresh, ECON) == Fraction(9, 40)
    # a higher class cap lets demand weigh in: 3/4 * 6/5 * 10/11
    assert device_availability(seasoned, Economics(class_weight_max=2.0)) == Fraction(9, 11)
    assert availability_scores({"a": seasoned, "b": fresh, "c": fresh}, ECON) == {1: Fraction(15, 22),
                                                                                  2: Fraction(9, 20)}


@settings(max_examples=200)
@given(st.lists(st.tuples(st.integers(0, 4), st.sampled_from(list(ProbeOutcome)), st.booleans()), max_size=30),
       st.lists(st.integers(0, 4), max_size=20))
def test_unknown_probes_never_change_uptime(base: list, extra_devices: list[int]) -> None:  # type: ignore[type-arg]
    """An unreachable gateway turns probes UNKNOWN: they are excluded, so uptime is unchanged."""
    sample = [p for k, (dev, outcome, avail) in enumerate(base) for p in probes(dev, [outcome], available=avail,
                                                                                    start=k)]
    extra = [p for k, dev in enumerate(extra_devices) for p in probes(dev, [UNKNOWN], start=1000 + k)]
    assert uptime_by_device(sample + extra) == uptime_by_device(sample)


# --- weights ------------------------------------------------------------------------------------------------


def test_weights_worked_example() -> None:
    # E = 1 TAO, uid 1 got 9.5e6 rao usage -> u_eff = 19/2000; availability 900:1100:297 of 2297.
    alloc = {1: Fraction(9_500_000)}
    avail = {1: Fraction(15, 22), 2: Fraction(5, 6), 3: Fraction(9, 40)}
    result = combine_weights(alloc, 10**9, avail, {1: 1, 2: 1, 3: 1})
    assert result.u_eff == Fraction(19, 2000)
    rest = Fraction(1981, 2000)
    assert result.weights == {
        1: Fraction(19, 2000) + rest * Fraction(900, 2297),
        2: rest * Fraction(1100, 2297),
        3: rest * Fraction(297, 2297),
    }
    assert sum(result.weights.values()) == 1


def test_no_eligible_devices_means_no_weights() -> None:
    result = combine_weights({}, 10**9, {}, {})
    assert result.weights is None
    assert combine_weights({}, 10**9, {}, {7: 0}).weights is None


def test_zero_availability_spreads_evenly_over_eligible_devices() -> None:
    result = combine_weights({1: Fraction(100_000_000)}, 10**9, {1: Fraction(0)}, {1: 1, 2: 3})
    # u_eff = 0.1; the remaining 0.9 is spread over 4 devices: uid 1 gets 1, uid 2 gets 3.
    assert result.weights == {1: Fraction(1, 10) + Fraction(9, 40), 2: Fraction(27, 40)}
    assert availability_fractions({}, {1: 1, 2: 3}) == {1: Fraction(1, 4), 2: Fraction(3, 4)}


def test_usage_is_never_normalized_up() -> None:
    # Only a little usage was earned and nobody has availability: usage stays A/E, the rest goes to devices.
    result = combine_weights({1: Fraction(10**6)}, 10**9, {}, {1: 1, 2: 1})
    assert result.weights is not None
    assert result.weights[1] == Fraction(1, 1000) + Fraction(999, 2000)
    assert result.weights[2] == Fraction(999, 2000)


def test_eligibility_floor_keeps_tiny_miners_visible() -> None:
    avail = {1: Fraction(10**9), 2: Fraction(1)}
    result = combine_weights({}, 10**9, avail, {1: 1, 2: 1, 3: 1})
    assert result.weights is not None
    w = result.weights
    assert sum(w.values()) == 1
    assert w[3] == w[2], "miners at the floor share the same weight"
    assert w[3] / max(w.values()) >= ELIGIBILITY_FLOOR
    top = max(w.values())
    assert all(round(float(x / top) * 65535) >= 1 for x in w.values()), "every eligible miner survives u16"


WEIGHT_CASE = st.tuples(
    st.dictionaries(st.integers(0, 9), st.integers(0, 10**9), max_size=6),
    st.dictionaries(st.integers(0, 9), st.fractions(min_value=0, max_value=10, max_denominator=50), max_size=8),
    st.dictionaries(st.integers(0, 9), st.integers(0, 4), max_size=8),
    st.integers(1, 10**12),
)


@settings(max_examples=300)
@given(WEIGHT_CASE)
def test_weights_sum_to_one_or_none(case: tuple) -> None:  # type: ignore[type-arg]
    alloc_int, avail, counts, emission = case
    # Usage only for miners with eligible devices and never above u_max * E (as score() guarantees).
    eligible = {uid for uid, n in counts.items() if n > 0}
    scale = Fraction(9, 10) * emission / max(sum(alloc_int.values()), 1)
    alloc = {uid: Fraction(a) * min(scale, 1) for uid, a in alloc_int.items() if uid in eligible}
    avail = {uid: v for uid, v in avail.items() if uid in eligible}
    result = combine_weights(alloc, emission, avail, counts)
    if not eligible:
        assert result.weights is None
        return
    assert result.weights is not None
    assert sum(result.weights.values()) == 1
    assert set(result.weights) == eligible
    assert all(w > 0 for w in result.weights.values())
    floats = to_float_weights(result.weights)
    assert math.isclose(math.fsum(floats.values()), 1.0, rel_tol=1e-12)
    assert list(floats) == sorted(floats)
    for uid in eligible:  # usage term is never scaled up by the combination
        assert result.weights[uid] >= 0
        assert result.weights[uid] * (1 + len(eligible) * ELIGIBILITY_FLOOR) >= alloc.get(uid, 0) / emission
