"""Hypothesis properties of score() (docs/ARCHITECTURE.md §10 "Properties", plus attack scenarios)."""

from __future__ import annotations

import math
from dataclasses import replace
from fractions import Fraction

from hypothesis import given, settings
from hypothesis import strategies as st

from spare.protocol.ledger import DemandStat, Rail
from spare.protocol.status import PeriodVerdict, ProbeOutcome, RejectReason
from spare.scoring import (
    ELIGIBILITY_FLOOR,
    CardBurn,
    DeviceRecord,
    HiddenJobResult,
    PeriodLedger,
    RailBurn,
    ScoringInputs,
    ScoringResult,
    score,
)
from spare.scoring.usage import counted_rails

from .builders import (
    CUR,
    ECON,
    HOUR_MS,
    RAO,
    admitted,
    device_id,
    device_pub,
    hotkey,
    jobs,
    lease_id,
    lease_leaf,
    probes,
    record,
    refund,
    scoring_inputs,
    shuffled,
)

PROPS = settings(max_examples=250, deadline=None)


def economic_view(result: ScoringResult) -> tuple:  # type: ignore[type-arg]
    """Everything except the human-readable notes."""
    return (result.weights, result.miners, result.u_eff, result.usage_pool_rao, result.usage_alloc_rao,
            result.rail_scales)


def counted_burn(inputs: ScoringInputs, unit: str) -> int:
    rails = counted_rails(inputs.economics, inputs.dev_network)
    card = sum(getattr(b, unit) for b in inputs.card_burns) if Rail.CARD.value in rails else 0
    return card + sum(getattr(b, unit) for b in inputs.burns if b.rail.value in rails)


@PROPS
@given(scoring_inputs())
def test_weights_sum_to_one_or_are_absent(inputs: ScoringInputs) -> None:
    result = score(inputs)
    any_eligible = any(m.verified_devices > 0 for m in result.miners)
    if not any_eligible:
        assert result.weights is None
        return
    assert result.weights is not None
    assert math.isclose(math.fsum(result.weights.values()), 1.0, rel_tol=1e-12)
    assert all(0 < w <= 1 for w in result.weights.values())
    assert set(result.weights) == {m.uid for m in result.miners if m.verified_devices > 0}


@PROPS
@given(scoring_inputs())
def test_owner_devices_are_reported_but_never_paid(inputs: ScoringInputs) -> None:
    result = score(inputs)
    owner_rows = [m for m in result.miners if m.hotkey == inputs.owner_hotkey]
    owned = [d for d in inputs.devices if d.miner_hotkey == inputs.owner_hotkey]
    assert sum(len(m.devices) for m in owner_rows) == len(owned)
    for m in owner_rows:
        assert result.weights is None or m.uid not in result.weights, "never pay the owner UID"
        assert (m.verified_devices, m.duplicate_devices, m.rejected_devices) == (0, 0, len(m.devices))
        assert m.usage_alloc_rao == 0 and m.availability_frac == 0 and m.weight == 0.0
        assert all(RejectReason.OWNER_HOTKEY in v.reasons and not v.ok for v in m.devices)
    others = [v for m in result.miners if m.hotkey != inputs.owner_hotkey for v in m.devices]
    assert all(RejectReason.OWNER_HOTKEY not in v.reasons for v in others)


@PROPS
@given(scoring_inputs())
def test_usage_allocation_is_bounded_by_burn_and_emission(inputs: ScoringInputs) -> None:
    result = score(inputs)
    total = sum((m.usage_alloc_rao for m in result.miners), Fraction(0))
    bound = min(Fraction(counted_burn(inputs, "rao")), Fraction(str(ECON.u_max)) * inputs.miner_emission_rao)
    assert result.usage_pool_rao <= bound
    assert total <= result.usage_pool_rao
    assert result.u_eff <= Fraction(str(ECON.u_max))
    for m in result.miners:
        assert 0 <= m.usage_alloc_rao <= m.usage_cap_rao or m.usage_alloc_rao == 0
    if inputs.gateway_fraud:
        assert total == 0


@PROPS
@given(scoring_inputs(), st.data())
def test_any_coalition_gets_less_than_its_burn(inputs: ScoringInputs, data: st.DataObject) -> None:
    """Card burns name the miner they were made for; the owner makes every pooled burn, so a coalition of the
    owner and any miners 'owns' those. Its usage reward is at most κ × the card burns naming its own hotkeys (whatever
    periods they cover) plus the pooled burns (κ = 0.95 on every rail), and so below that burn: a coalition nobody
    burned for gets nothing."""
    result = score(inputs)
    uids = [m.uid for m in result.miners]
    coalition = data.draw(st.sets(st.sampled_from(uids)) if uids else st.just(set()))
    paid = sum((m.usage_alloc_rao for m in result.miners if m.uid in coalition), Fraction(0))
    if inputs.tao_usd_uusd is None:
        assert paid == 0
        return
    hotkeys = {m.hotkey for m in result.miners if m.uid in coalition}
    rails = counted_rails(inputs.economics, inputs.dev_network)
    own_burn = sum(b.uusd for b in inputs.burns if b.rail.value in rails)
    own_burn += sum(b.uusd for b in inputs.card_burns if b.miner_hotkey in hotkeys)
    worth = paid * inputs.tao_usd_uusd / RAO
    assert worth <= Fraction(19, 20) * own_burn
    assert paid == 0 or worth < own_burn


@PROPS
@given(scoring_inputs(), st.data())
def test_input_order_never_changes_the_result(inputs: ScoringInputs, data: st.DataObject) -> None:
    first = score(inputs)
    assert score(inputs) == first, "same inputs, same result"
    assert score(shuffled(inputs, data.draw)) == first


@PROPS
@given(scoring_inputs(), st.data())
def test_bad_periods_zero_only_themselves(inputs: ScoringInputs, data: st.DataObject) -> None:
    """Making one period BAD is exactly the same as that period being GOOD but empty: its own leaves and
    claims vanish and every other period still counts (the card periods are the window's here)."""
    index = data.draw(st.integers(0, len(inputs.periods) - 1))
    target = inputs.periods[index]
    verdict = data.draw(st.sampled_from([v for v in PeriodVerdict if v is not PeriodVerdict.GOOD]))

    def with_period(p: PeriodLedger) -> ScoringInputs:
        periods = tuple(p if i == index else q for i, q in enumerate(inputs.periods))
        return replace(inputs, periods=periods, card_periods=periods)

    bad = score(with_period(replace(target, verdict=verdict)))
    empty = score(with_period(PeriodLedger(target.period, PeriodVerdict.GOOD)))
    assert economic_view(bad) == economic_view(empty)


@PROPS
@given(scoring_inputs(), st.lists(st.tuples(st.integers(0, 8), st.integers(0, 3)), max_size=25))
def test_unreachable_gateway_leaves_availability_unchanged(
    inputs: ScoringInputs, extra: list[tuple[int, int]]
) -> None:
    """When neither the probe link nor the relay answers, probes are UNKNOWN and are simply excluded."""
    unknown = [p for k, (dev, period) in enumerate(extra)
               for p in probes(dev, [ProbeOutcome.UNKNOWN], period=period, start=5000 + k)]
    before = score(inputs)
    after = score(replace(inputs, probes=(*inputs.probes, *unknown)))
    assert after == before


@PROPS
@given(scoring_inputs(), st.lists(st.sampled_from([(0, 0), (1, 0), (0, 1)]), min_size=1, max_size=60))
def test_one_renters_demand_spam_cannot_move_weights(inputs: ScoringInputs, activity: list[tuple[int, int]]) -> None:
    """One renter hammering a class (counted at most once per class per period) leaves its dw at 1."""
    spam = tuple(DemandStat(served_renters=s, unmet_renters=u) for s, u in activity)
    for cls in ("pixel-8a", "pixel-9"):
        if cls in inputs.demand:
            continue
        before = score(inputs)
        after = score(replace(inputs, demand={**inputs.demand, cls: spam}))
        assert after.demand_weights[cls] == 1
        assert economic_view(after) == economic_view(before)


# --- refund debts and moved phones ------------------------------------------------------------------------


@PROPS
@given(fleet=st.integers(1, 8), others=st.integers(1, 4), chargeback=st.integers(1, 5_000_000_000),
       emission=st.integers(10**8, 10**12), price=st.integers(10_000_000, 2_000_000_000))
def test_moving_a_phone_never_lowers_the_debt_repaid(fleet: int, others: int, chargeback: int, emission: int,
                                                     price: int) -> None:
    """R4 E1: F (uid 2) runs ``fleet`` phones and one of them is charged back. Whether that phone stays on F or is
    re-enrolled on a fresh hotkey F2 (uid 3, same device_id), F and F2 together lose at least as much weight to the
    debt (up to the eligibility floor a second hotkey keeps): moving the phone sheds nothing."""
    back = refund(7, period=1, uid=2, pub=20, amount=-chargeback)
    honest = [(100 + i, 10 + i, 100 + i) for i in range(others)]  # (device_pub, uid, device_id) by number
    stay = [(20 + i, 2, 20 + i) for i in range(fleet)]
    move = [(40, 3, 20), *stay[1:]]
    hidden = tuple(job for _, _, dev in (*honest, *stay) for job in jobs(dev, [True]))

    def lost(mine: list[tuple[int, int, int]]) -> float:
        phones = (*honest, *mine)
        period = PeriodLedger(1, PeriodVerdict.GOOD, (), {}, HOUR_MS, tuple(admitted(pub) for pub, _, _ in phones))
        clean = ScoringInputs(
            economics=ECON, dev_network=False, current_attest_period=CUR, miner_emission_rao=emission,
            tao_usd_uusd=price, devices=tuple(record(pub, uid=uid, dev_id=dev) for pub, uid, dev in phones),
            hidden_jobs=hidden, periods=(period,), card_periods=(period,),
            probes=tuple(x for pub, _, _ in phones for x in probes(pub, [ProbeOutcome.OK], period=1)),
            device_ids={device_pub(20): device_id(20)},
            hotkey_uids={hotkey(uid): uid for uid in (2, 3, *(uid for _, uid, _ in honest))})
        before, after = score(clean).weights, score(replace(clean, refunds=(back,))).weights
        assert before is not None and after is not None
        return sum(before.get(uid, 0.0) - after.get(uid, 0.0) for uid in (2, 3))

    assert lost(move) >= lost(stay) - 3 * float(ELIGIBILITY_FLOOR)


# --- the fabricate-and-burn coalition end to end -----------------------------------------------------------

AMOUNT = st.integers(1, 16_000_000)


@PROPS
@given(
    fake=st.lists(AMOUNT, min_size=1, max_size=4),
    honest=st.lists(AMOUNT, max_size=4),
    honest_burn_share=st.fractions(min_value=0, max_value=2),
    rail=st.sampled_from([Rail.CARD, Rail.FAKE]),
    coalition_burns=st.booleans(),
    claim_factor=st.fractions(min_value=0, max_value=3),
    unmet=st.integers(0, 50),
    price=st.integers(10_000_000, 2_000_000_000),
    emission=st.integers(10**8, 10**13),
)
def test_fabricated_revenue_never_pays_back_its_burn(
    fake: list[int], honest: list[int], honest_burn_share: Fraction, rail: Rail, coalition_burns: bool,
    claim_factor: Fraction, unmet: int, price: int, emission: int,
) -> None:
    """A miner colludes with the owner: the gateway invents leases worth X on a scarce model (high demand
    weight), and honest miners rent alongside. Whether the owner burns exactly β·X for the invented leases or
    (on card, where every burn names its miner) nothing at all, the miner's usage allocation is always worth less
    than what was burned for it."""
    beta = Fraction(str(ECON.rails[rail.value].beta))
    x = 5 * sum(fake)
    leaves = [lease_leaf(i + 1, period=1, uid=1, pub=1, amount=5 * a, rail=rail, cls="pixel-9")
              for i, a in enumerate(fake)]
    leaves += [lease_leaf(100 + i, period=1, uid=2 + i, pub=2 + i, amount=a, rail=rail) for i, a in enumerate(honest)]
    devices: list[DeviceRecord] = [record(1, uid=1, cls="pixel-9")]
    devices += [record(2 + i, uid=2 + i) for i in range(len(honest))]
    passes = tuple(HiddenJobResult(lease_id(500 + i), device_id(d), True) for i, d in enumerate(range(1, 6)))
    coalition_burn = beta * x if coalition_burns or rail is Rail.FAKE else Fraction(0)
    burns, card_burns = [], []
    if rail is Rail.CARD:
        card_burns = [CardBurn(hotkey(1), int(coalition_burn) * RAO // price, int(coalition_burn), 1, 1, x)]
        card_burns += [CardBurn(hotkey(2 + i), int(beta * a * honest_burn_share) * RAO // price,
                                int(beta * a * honest_burn_share), 1, 1, a) for i, a in enumerate(honest)]
    else:
        burn_uusd = int(coalition_burn) + int(beta * sum(honest) * honest_burn_share)
        burns = [RailBurn(rail, burn_uusd * RAO // price, burn_uusd)]
    period = PeriodLedger(1, PeriodVerdict.GOOD, tuple(leaves), {rail.value: int((x + sum(honest)) * claim_factor)})
    inputs = ScoringInputs(
        economics=ECON, dev_network=True, current_attest_period=CUR, miner_emission_rao=emission,
        tao_usd_uusd=price, devices=tuple(devices), hidden_jobs=passes, periods=(period,), card_periods=(period,),
        burns=tuple(burns), card_burns=tuple(card_burns),
        demand={"pixel-9": (DemandStat(served_renters=3, unmet_renters=unmet),)},
        owner_hotkey=hotkey(999),
    )
    result = score(inputs)
    paid = {m.uid: m.usage_alloc_rao for m in result.miners}[1]
    assert paid * price / RAO <= Fraction(19, 20) * coalition_burn
    assert paid == 0 or paid * price / RAO < coalition_burn
