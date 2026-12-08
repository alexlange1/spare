"""Availability scores (time admitted x probes x reliability) and the final weight vector."""

from __future__ import annotations

import math
from fractions import Fraction

from hypothesis import given, settings
from hypothesis import strategies as st

from spare.config import Economics
from spare.protocol.status import PeriodVerdict, ProbeOutcome
from spare.scoring import (
    ELIGIBILITY_FLOOR,
    AvailabilityDevice,
    PeriodLedger,
    Probes,
    ScoringInputs,
    availability_scores,
    combine_weights,
    device_availability,
    probe_counts,
    score,
    to_float_weights,
    window_time,
)
from spare.scoring.weights import availability_fractions

from .builders import CUR, ECON, HOUR_MS, RAO, admitted, device_pub, jobs, probes, record

OK, BAD, TIMEOUT, UNKNOWN = ProbeOutcome.OK, ProbeOutcome.BAD_SIG, ProbeOutcome.TIMEOUT, ProbeOutcome.UNKNOWN
GOOD = PeriodVerdict.GOOD


# --- availability -------------------------------------------------------------------------------------------


def test_probes_count_only_while_admitted_in_good_periods() -> None:
    periods = [PeriodLedger(1, GOOD, up_ms=HOUR_MS, available=(admitted(1), admitted(2, 60_000))),
               PeriodLedger(2, GOOD, up_ms=HOUR_MS, available=(admitted(2),)),
               PeriodLedger(3, PeriodVerdict.LATE_COMMIT, up_ms=HOUR_MS, available=(admitted(1),))]
    window = window_time(periods)
    sample = probes(1, [OK, OK, OK, TIMEOUT, UNKNOWN, UNKNOWN], period=1)
    sample += probes(1, [TIMEOUT, TIMEOUT], period=2, start=10)  # not admitted in period 2
    sample += probes(1, [OK], period=3, start=20)  # period 3 is not GOOD
    sample += probes(2, [BAD], period=1) + probes(2, [OK], period=2, start=1)
    table = probe_counts(sample, window)
    assert table[device_pub(1)] == Probes(ok=3, total=4)
    assert table[device_pub(2)].fraction == Fraction(1, 2)
    assert device_pub(3) not in table
    assert Probes(0, 0).fraction == 0


def test_admitted_time_is_a_share_of_the_gateways_up_time() -> None:
    periods = [PeriodLedger(p, GOOD, up_ms=HOUR_MS, available=(admitted(1), *([admitted(2)] if p == 0 else [])))
               for p in range(24)]
    periods.append(PeriodLedger(24, PeriodVerdict.MISSING_COMMIT, up_ms=HOUR_MS, available=(admitted(2),)))
    window = window_time(periods)
    assert window.up_ms == 24 * HOUR_MS
    assert window.time(device_pub(1)) == 1 and window.time(device_pub(2)) == Fraction(1, 24)
    assert window.time(device_pub(3)) == 0
    assert window_time([PeriodLedger(0, GOOD)]).time(device_pub(1)) == 0, "no up time, no availability"


def test_device_availability_worked_example() -> None:
    # time 1, probes 3/4, dw 1.2 capped at class_weight_max 1, r = 10/11, has passed -> 15/22
    seasoned = AvailabilityDevice(uid=1, time=Fraction(1), probes=Probes(3, 4), demand_weight=Fraction(6, 5),
                                  reliability=Fraction(10, 11), has_passed_job=True)
    assert device_availability(seasoned, ECON) == Fraction(15, 22)
    # new device: half the time, probes 1/1, r = 9/10, factor 1/2 -> 9/40
    fresh = AvailabilityDevice(uid=2, time=Fraction(1, 2), probes=Probes(1, 1), demand_weight=Fraction(1),
                               reliability=Fraction(9, 10), has_passed_job=False)
    assert device_availability(fresh, ECON) == Fraction(9, 40)
    # a higher class cap lets demand weigh in: 3/4 * 6/5 * 10/11
    assert device_availability(seasoned, Economics(class_weight_max=2.0)) == Fraction(9, 11)
    assert availability_scores({"a": seasoned, "b": fresh, "c": fresh}, ECON) == {1: Fraction(15, 22),
                                                                                  2: Fraction(9, 20)}


@settings(max_examples=200)
@given(st.lists(st.tuples(st.integers(0, 4), st.sampled_from(list(ProbeOutcome)), st.integers(0, 3)), max_size=30),
       st.lists(st.tuples(st.integers(0, 4), st.integers(0, 3)), max_size=20))
def test_unknown_probes_never_change_the_counts(base: list, extra: list) -> None:  # type: ignore[type-arg]
    """An unreachable gateway turns probes UNKNOWN: they are excluded, so the counts are unchanged."""
    window = window_time([PeriodLedger(p, GOOD, up_ms=HOUR_MS, available=tuple(admitted(i) for i in range(4)))
                          for p in range(3)])
    sample = [p for k, (dev, outcome, period) in enumerate(base)
              for p in probes(dev, [outcome], period=period, start=k)]
    unknown = [p for k, (dev, period) in enumerate(extra)
               for p in probes(dev, [UNKNOWN], period=period, start=1000 + k)]
    assert probe_counts(sample + unknown, window) == probe_counts(sample, window)


def _two_miners(periods: list[PeriodLedger], probe_list: list) -> ScoringInputs:  # type: ignore[type-arg]
    """uid 1 has device 1, uid 2 device 2; both passed a hidden job (r = 10/11); no usage."""
    return ScoringInputs(economics=ECON, dev_network=False, current_attest_period=CUR, miner_emission_rao=RAO,
                         tao_usd_uusd=None, devices=(record(1, uid=1), record(2, uid=2)),
                         hidden_jobs=tuple(jobs(1, [True]) + jobs(2, [True])), probes=tuple(probe_list),
                         periods=tuple(periods))


def test_part_time_phone_gets_its_share_of_the_time() -> None:
    """ECO-2 / NEW-1: phone 1 is admitted all day (144 OK probes); phone 2 only for the first hour, where it
    answers its 6 probes, and times out the 138 probes of the rest of the day. Phone 2 used to score like phone 1;
    now it gets 1/24 of it."""
    periods = [PeriodLedger(p, GOOD, up_ms=HOUR_MS, available=(admitted(1), *([admitted(2)] if p == 0 else [])))
               for p in range(24)]
    probe_list = [x for p in range(24) for x in probes(1, [OK] * 6, period=p, start=6 * p)]
    probe_list += probes(2, [OK] * 6, period=0)
    probe_list += [x for p in range(1, 24) for x in probes(2, [TIMEOUT] * 6, period=p, start=6 * p)]
    rows = {m.uid: m for m in score(_two_miners(periods, probe_list)).miners}
    assert rows[1].availability_score == Fraction(10, 11)
    assert rows[2].availability_score == rows[1].availability_score / 24
    assert (rows[1].probes_ok, rows[1].probes_total, rows[1].uptime) == (144, 144, 1)
    assert (rows[2].probes_ok, rows[2].probes_total, rows[2].uptime) == (6, 6, Fraction(1, 24))


def test_a_gateway_outage_costs_nothing() -> None:
    """The gateway is down for half of period 1 and all of period 2: up time and admitted time shrink alike, the
    probes the phones answer meanwhile do not count, and every score stays the same."""
    steady = [PeriodLedger(p, GOOD, up_ms=HOUR_MS, available=(admitted(1), admitted(2, HOUR_MS // 2)))
              for p in range(4)]
    outage = [steady[0], PeriodLedger(1, GOOD, up_ms=HOUR_MS // 2,
                                      available=(admitted(1, HOUR_MS // 2), admitted(2, HOUR_MS // 4))),
              PeriodLedger(2, GOOD), steady[3]]
    probe_list = [x for p in range(4) for pub in (1, 2) for x in probes(pub, [OK, OK], period=p, start=2 * p)]
    before, after = score(_two_miners(steady, probe_list)), score(_two_miners(outage, probe_list))
    assert after.weights == before.weights
    assert [m.availability_score for m in after.miners] == [m.availability_score for m in before.miners]
    assert {m.uid: m.uptime for m in after.miners} == {1: 1, 2: Fraction(1, 2)}


def test_no_up_time_in_the_window_means_no_availability() -> None:
    periods = [PeriodLedger(p, GOOD) for p in range(3)]
    result = score(_two_miners(periods, probes(1, [OK], period=0) + probes(2, [OK], period=1)))
    assert all(m.availability_score == 0 and m.probes_total == 0 for m in result.miners)
    assert result.weights == {1: 0.5, 2: 0.5}  # ΣV = 0: spread evenly over the eligible devices


def test_real_lease_failures_lower_availability_and_close_the_gate() -> None:
    """ECO-4: real leases that end provisioning_failed or host_error count against the phone's reliability."""
    periods = [PeriodLedger(0, GOOD, up_ms=HOUR_MS, available=(admitted(1, leases=10, failures=5),
                                                               admitted(2, leases=10)))]
    probe_list = probes(1, [OK], period=0) + probes(2, [OK], period=0)
    rows = {m.uid: m for m in score(_two_miners(periods, probe_list)).miners}
    assert rows[1].reliability == Fraction(5 + 10, 10 + 10) and rows[1].gated  # r_real below r_hidden = 10/11
    assert rows[2].reliability == Fraction(1 + 9, 1 + 10) and not rows[2].gated  # 10 served leases add nothing
    assert rows[1].availability_score == Fraction(3, 4) and rows[2].availability_score == Fraction(10, 11)
    assert (rows[1].tests_passed, rows[1].tests_total) == (1, 1), "the status row still shows the hidden jobs"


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


def test_debts_come_from_usage_then_availability() -> None:
    """uid 1 owes 0.15 of the emission: its 0.1 of usage first, then 0.05 of availability. All of it goes to uid 2's
    availability; nobody's usage is scaled."""
    alloc = {1: Fraction(10**8)}
    avail = {1: Fraction(1), 2: Fraction(1)}
    clean = combine_weights(alloc, 10**9, avail, {1: 1, 2: 1})
    owing = combine_weights(alloc, 10**9, avail, {1: 1, 2: 1}, {(1, 1): Fraction(15 * 10**7)})
    assert clean.weights == {1: Fraction(11, 20), 2: Fraction(9, 20)}
    assert owing.weights == {1: Fraction(2, 5), 2: Fraction(3, 5)}
    assert clean.u_eff == Fraction(1, 10) and owing.u_eff == 0
    assert owing.availability_frac == clean.availability_frac
    assert owing.passed == {}


def test_a_debt_beyond_the_whole_weight_is_forgiven() -> None:
    usage = {3: Fraction(2 * 10**8)}
    result = combine_weights(usage, 10**9, {1: Fraction(1), 2: Fraction(1)}, {1: 1, 2: 1, 3: 1},
                             {(1, 1): Fraction(10**9)})
    assert result.weights is not None and sum(result.weights.values()) == 1
    total = 1 + ELIGIBILITY_FLOOR  # uid 1 keeps only the eligibility floor
    assert result.weights == {1: ELIGIBILITY_FLOOR / total, 2: Fraction(4, 5) / total, 3: Fraction(1, 5) / total}


def test_what_the_first_debtor_cannot_absorb_passes_to_the_second() -> None:
    """R4 E1: a debt names the uid charged first and the uid charged the rest. uid 1 holds 0.2 of the weight and owes
    0.5: its 0.2 goes first, the other 0.3 (3/5 of the debt) passes to uid 2, and uid 3 (no debt names it) gets all
    0.5. While uid 1 can absorb the debt, uid 2 pays nothing, and it takes nothing of what uid 1 loses either."""
    avail = {1: Fraction(2), 2: Fraction(4), 3: Fraction(4)}
    counts = {1: 1, 2: 1, 3: 1}
    owing = combine_weights({}, 10**9, avail, counts, {(1, 2): Fraction(5 * 10**8)})
    total = 1 + ELIGIBILITY_FLOOR  # uid 1 keeps only the eligibility floor
    assert owing.weights == {1: ELIGIBILITY_FLOOR / total, 2: Fraction(1, 10) / total, 3: Fraction(9, 10) / total}
    assert owing.passed == {(1, 2): Fraction(3, 5)}
    small = combine_weights({}, 10**9, avail, counts, {(1, 2): Fraction(10**8)})
    assert small.weights == {1: Fraction(1, 10), 2: Fraction(2, 5), 3: Fraction(1, 2)}
    assert small.passed == {}


def test_a_uid_pays_what_it_is_charged_first_before_what_is_passed_on() -> None:
    """uid 1 (weight 0.2) owes 0.3 with uid 2 behind it and 0.1 with uid 3 behind it: its weight is spread over both
    in proportion, so half of each passes on. uid 2 (weight 0.3) owes 0.2 itself: it pays that first and has 0.1
    left for the 0.15 passed on to it; uid 3 pays the 0.05 passed on to it. uid 4 gets all that was taken."""
    avail = {1: Fraction(2), 2: Fraction(3), 3: Fraction(2), 4: Fraction(3)}
    debts = {(1, 2): Fraction(3 * 10**8), (1, 3): Fraction(10**8), (2, 2): Fraction(2 * 10**8)}
    owing = combine_weights({}, 10**9, avail, {1: 1, 2: 1, 3: 1, 4: 1}, debts)
    assert owing.passed == {(1, 2): Fraction(1, 2), (1, 3): Fraction(1, 2)}
    total = 1 + 2 * ELIGIBILITY_FLOOR
    assert owing.weights == {1: ELIGIBILITY_FLOOR / total, 2: ELIGIBILITY_FLOOR / total,
                             3: Fraction(3, 20) / total, 4: Fraction(17, 20) / total}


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


@settings(max_examples=300)
@given(WEIGHT_CASE, st.dictionaries(st.tuples(st.integers(0, 9), st.integers(0, 9)), st.integers(1, 10**12),
                                    max_size=4))
def test_debts_never_raise_a_debtor(case: tuple, debts: dict[tuple[int, int], int]) -> None:  # type: ignore[type-arg]
    """With debts the vector still sums to 1 and u_eff never grows. While a miner no debt names holds availability
    weight to take what the debtors lose, no uid a debt names (charged first, or for the rest) ends higher than
    without the debts (up to the eligibility floor's normalization)."""
    alloc_int, avail, counts, emission = case
    eligible = {uid for uid, n in counts.items() if n > 0}
    scale = Fraction(9, 10) * emission / max(sum(alloc_int.values()), 1)
    alloc = {uid: Fraction(a) * min(scale, 1) for uid, a in alloc_int.items() if uid in eligible}
    avail = {uid: v for uid, v in avail.items() if uid in eligible}
    clean = combine_weights(alloc, emission, avail, counts)
    owing = combine_weights(alloc, emission, avail, counts, {key: Fraction(d) for key, d in debts.items()})
    if not eligible:
        assert owing.weights is None
        return
    assert clean.weights is not None and owing.weights is not None
    assert sum(owing.weights.values()) == 1
    assert owing.u_eff <= clean.u_eff
    assert all(first != second and 0 < share <= 1 for (first, second), share in owing.passed.items())
    named = {uid for key in debts for uid in key}
    if any(frac > 0 and uid not in named for uid, frac in clean.availability_frac.items()):
        slack = 1 + len(eligible) * ELIGIBILITY_FLOOR
        for uid in named:
            assert owing.weights.get(uid, 0) <= max(clean.weights.get(uid, 0), ELIGIBILITY_FLOOR) * slack
