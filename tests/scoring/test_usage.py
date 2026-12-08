"""Usage scores, rail scales, caps, the pool and water-filling."""

from __future__ import annotations

from fractions import Fraction

from hypothesis import given, settings
from hypothesis import strategies as st

from spare.protocol.ledger import Rail
from spare.protocol.status import PeriodVerdict
from spare.scoring import PeriodLedger, RailBurn, UsageDevice, compute_usage, rail_scale, usage_pool, water_fill

from .builders import ECON, RAO, adjustment_leaf, device_pub, hotkey, lease_leaf, usd_worth

PRICE = 400_000_000  # $400 per TAO


def dev(uid: int, cls: str = "pixel-8a") -> UsageDevice:
    return UsageDevice(uid=uid, miner_hotkey=hotkey(uid), demand_class=cls)


def run(periods, devices, burns, *, dw=None, emission=RAO, price=PRICE, dev_network=False, fraud=False):  # noqa: ANN001, ANN202
    return compute_usage(periods=periods, devices=devices, dw=dw or {}, burns=burns, economics=ECON,
                         dev_network=dev_network, emission_rao=emission, tao_usd_uusd=price, gateway_fraud=fraud)


# --- water-filling ------------------------------------------------------------------------------------------


def test_water_fill_worked_example() -> None:
    # Pool 100 split 1:1:2 -> 25/25/50; uid 3 capped at 30 -> 70 left split 1:1 -> 35/35.
    alloc = water_fill(Fraction(100), {1: Fraction(1), 2: Fraction(1), 3: Fraction(2)},
                       {1: Fraction(1000), 2: Fraction(1000), 3: Fraction(30)})
    assert alloc == {1: 35, 2: 35, 3: 30}


def test_water_fill_leaves_remainder_unallocated() -> None:
    alloc = water_fill(Fraction(100), {1: Fraction(1), 2: Fraction(3)}, {1: Fraction(10), 2: Fraction(20)})
    assert alloc == {1: 10, 2: 20}, "usage is never normalized up past the caps"


def test_water_fill_ignores_zero_score_or_cap() -> None:
    alloc = water_fill(Fraction(10), {1: Fraction(0), 2: Fraction(5), 3: Fraction(5)},
                       {1: Fraction(100), 2: Fraction(0), 3: Fraction(100)})
    assert alloc == {1: 0, 2: 0, 3: 10}


POS = st.fractions(min_value=0, max_value=10**6, max_denominator=1000)


@settings(max_examples=300)
@given(POS, st.dictionaries(st.integers(0, 20), st.tuples(POS, POS), max_size=10))
def test_water_fill_properties(pool: Fraction, entries: dict[int, tuple[Fraction, Fraction]]) -> None:
    scores = {k: s for k, (s, _) in entries.items()}
    caps = {k: c for k, (_, c) in entries.items()}
    alloc = water_fill(pool, scores, caps)
    live = [k for k in scores if scores[k] > 0 and caps[k] > 0]
    assert sum(alloc.values()) == min(pool, sum((caps[k] for k in live), Fraction(0)))
    for k in scores:
        assert 0 <= alloc[k] <= caps[k]
        if k not in live:
            assert alloc[k] == 0
    uncapped = [k for k in live if alloc[k] < caps[k]]
    for a in uncapped:  # uncapped participants are paid strictly in proportion to score
        for b in uncapped:
            assert alloc[a] * scores[b] == alloc[b] * scores[a]
    for a in uncapped:  # nobody capped got a larger share per score than an uncapped one
        for k in live:
            assert alloc[k] * scores[a] <= alloc[a] * scores[k]


# --- scale and pool -----------------------------------------------------------------------------------------


def test_rail_scale_and_pool() -> None:
    beta = Fraction(4, 5)
    assert rail_scale(6_000_000, 15_000_000, beta) == Fraction(1, 2)
    assert rail_scale(50_000_000, 15_000_000, beta) == 1
    assert rail_scale(5, 0, beta) == 0
    assert usage_pool(15_000_000, RAO, Fraction(9, 10)) == 15_000_000
    assert usage_pool(10**10, RAO, Fraction(9, 10)) == 900_000_000


# --- compute_usage ------------------------------------------------------------------------------------------


def test_usage_worked_example() -> None:
    """Card: claimed $15 (header), verified burn $6 -> s = 6 / (0.8 * 15) = 1/2.
    uid 1 earned $10 -> cap = 0.95 * 0.8 * 0.5 * $10 = $3.80 = 9_500_000 rao at $400/TAO.
    Pool = min(15_000_000 rao burned, 0.9 * 1 TAO) = 15_000_000 rao -> uid 1 gets its cap."""
    periods = [PeriodLedger(100, PeriodVerdict.GOOD, (lease_leaf(1, period=100, uid=1, pub=1, amount=10_000_000),),
                            {"card": 15_000_000})]
    result = run(periods, {device_pub(1): dev(1)}, [RailBurn(Rail.CARD, 15_000_000, 6_000_000)],
                 dw={"pixel-8a": Fraction(6, 5)})
    assert result.rail_scales == {"card": Fraction(1, 2), "gamma": 0}
    assert result.scores == {1: 12_000_000}
    assert result.caps_rao == {1: 9_500_000}
    assert result.pool_rao == 15_000_000
    assert result.alloc_rao == {1: 9_500_000}
    assert result.amounts_uusd == {1: 10_000_000}


def test_understated_claims_are_raised_to_paid_amounts() -> None:
    periods = [PeriodLedger(1, PeriodVerdict.GOOD, (lease_leaf(1, period=1, uid=1, pub=1, amount=10_000_000),),
                            {"card": 1})]
    result = run(periods, {device_pub(1): dev(1)}, [RailBurn(Rail.CARD, 10**9, 4_000_000)])
    assert result.rail_scales["card"] == Fraction(1, 2), "claims below the paid amount do not inflate s"


def test_bad_periods_ineligible_devices_and_adjustments() -> None:
    periods = [
        PeriodLedger(1, PeriodVerdict.GOOD, (
            lease_leaf(1, period=1, uid=1, pub=1, amount=10_000_000),
            lease_leaf(2, period=1, uid=2, pub=2, amount=10_000_000),  # device 2 not allowed usage
        )),
        PeriodLedger(2, PeriodVerdict.LATE_COMMIT, (lease_leaf(3, period=2, uid=1, pub=1, amount=80_000_000),)),
        PeriodLedger(3, PeriodVerdict.GOOD, (adjustment_leaf(1, period=3, uid=1, pub=1, amount=-4_000_000),)),
    ]
    result = run(periods, {device_pub(1): dev(1)}, [RailBurn(Rail.CARD, 10**9, 10**9)])
    assert result.amounts_uusd == {1: 6_000_000}
    assert "period 2 pays no usage: late_commit" in result.notes


def test_net_refunds_clamp_at_zero() -> None:
    periods = [PeriodLedger(1, PeriodVerdict.GOOD, (
        lease_leaf(1, period=1, uid=1, pub=1, amount=1_000_000),
        adjustment_leaf(1, period=1, uid=1, pub=1, amount=-5_000_000),
    ))]
    result = run(periods, {device_pub(1): dev(1)}, [RailBurn(Rail.CARD, 10**9, 10**9)])
    assert result.amounts_uusd == {1: 0}
    assert result.scores == {1: 0}
    assert result.total_alloc_rao == 0


def test_fake_rail_counts_only_on_dev_networks() -> None:
    periods = [PeriodLedger(1, PeriodVerdict.GOOD, (lease_leaf(1, period=1, uid=1, pub=1, amount=10_000_000,
                                                               rail=Rail.FAKE),), {"fake": 10_000_000})]
    burns = [RailBurn(Rail.FAKE, 20_000_000, 8_000_000)]
    off = run(periods, {device_pub(1): dev(1)}, burns)
    assert off.total_alloc_rao == 0 and off.pool_rao == 0
    assert "leaves on rail fake not counted" in off.notes and "burn on rail fake not counted" in off.notes
    on = run(periods, {device_pub(1): dev(1)}, burns, dev_network=True)
    assert on.rail_scales["fake"] == 1
    assert on.alloc_rao == {1: 19_000_000}  # 0.95 * 0.8 * $10 = $7.60 = 19_000_000 rao


def test_no_price_or_fraud_zeroes_usage() -> None:
    periods = [PeriodLedger(1, PeriodVerdict.GOOD, (lease_leaf(1, period=1, uid=1, pub=1, amount=10_000_000),))]
    burns = [RailBurn(Rail.CARD, 10**9, 10**9)]
    assert run(periods, {device_pub(1): dev(1)}, burns, price=None).total_alloc_rao == 0
    fraud = run(periods, {device_pub(1): dev(1)}, burns, fraud=True)
    assert fraud.pool_rao == 0 and fraud.total_alloc_rao == 0


def test_hotkey_mismatch_and_repeated_leaves_are_ignored() -> None:
    leaf = lease_leaf(1, period=1, uid=1, pub=1, amount=10_000_000)
    periods = [
        PeriodLedger(1, PeriodVerdict.GOOD, (leaf, lease_leaf(2, period=1, uid=5, pub=1, amount=10_000_000))),
        PeriodLedger(2, PeriodVerdict.GOOD, (leaf.model_copy(update={"period": 2}),)),
    ]
    result = run(periods, {device_pub(1): dev(1)}, [RailBurn(Rail.CARD, 10**9, 10**9)])
    assert result.amounts_uusd == {1: 10_000_000}
    assert any("repeated leaf" in n for n in result.notes)
    assert any("bound elsewhere" in n for n in result.notes)


# --- coalition bound ----------------------------------------------------------------------------------------


@settings(max_examples=200)
@given(
    fake_units=st.integers(1, 10_000_000),
    honest=st.lists(st.integers(0, 50_000_000), max_size=4),
    honest_burn_share=st.fractions(min_value=0, max_value=2),
    rail=st.sampled_from([Rail.CARD, Rail.FAKE, Rail.GAMMA]),
    claim_factor=st.fractions(min_value=0, max_value=2),
    dw_coalition=st.sampled_from([Fraction(1), Fraction(3, 2), Fraction(3)]),
    price=st.integers(1_000_000, 2_000_000_000),
    emission=st.integers(10**6, 10**13),
)
def test_coalition_never_recovers_its_burn(
    fake_units: int, honest: list[int], honest_burn_share: Fraction, rail: Rail, claim_factor: Fraction,
    dw_coalition: Fraction, price: int, emission: int,
) -> None:
    """Miner + owner fabricate X of revenue on one rail and burn exactly β·X for it. Honest miners rent too,
    and the owner burns any amount (under or over β) for their revenue. Whatever the header claims and demand
    weights, the coalition's usage allocation is worth at most κ·β·X < β·X."""
    beta = Fraction(str(ECON.rails[rail.value].beta))
    kappa = Fraction(str(ECON.rails[rail.value].kappa))
    fake_x = 5 * fake_units  # β·X is a whole number of micro-USD for β in {0.8, 1}
    leaves = [lease_leaf(1, period=1, uid=1, pub=1, amount=fake_x, rail=rail, cls="scarce")]
    leaves += [lease_leaf(10 + i, period=1, uid=10 + i, pub=10 + i, amount=a, rail=rail) for i, a in enumerate(honest)]
    devices = {device_pub(1): dev(1, "scarce")} | {device_pub(10 + i): dev(10 + i) for i in range(len(honest))}
    coalition_burn = beta * fake_x
    burn_uusd = int(coalition_burn) + int(beta * sum(honest) * honest_burn_share)
    burns = [RailBurn(rail, burn_uusd * RAO // price, burn_uusd)]
    claims = {rail.value: int((fake_x + sum(honest)) * claim_factor)}
    result = run([PeriodLedger(1, PeriodVerdict.GOOD, tuple(leaves), claims)], devices, burns,
                 dw={"scarce": dw_coalition}, emission=emission, price=price, dev_network=True)
    worth = usd_worth(result.alloc_rao.get(1, Fraction(0)), price)
    assert worth <= kappa * coalition_burn < coalition_burn


@settings(max_examples=200)
@given(
    amounts=st.lists(st.tuples(st.integers(0, 7), st.sampled_from(list(Rail)), st.integers(0, 50_000_000)),
                     max_size=12),
    burns=st.lists(st.tuples(st.integers(0, 10**10), st.integers(0, 200_000_000)), min_size=3, max_size=3),
    claims=st.lists(st.integers(0, 200_000_000), min_size=3, max_size=3),
    price=st.integers(1_000_000, 2_000_000_000),
    coalition=st.sets(st.integers(0, 7)),
)
def test_any_coalition_gets_at_most_kappa_times_burn(
    amounts: list[tuple[int, Rail, int]], burns: list[tuple[int, int]], claims: list[int], price: int,
    coalition: set[int],
) -> None:
    """The owner makes every burn, so a coalition with the owner 'owns' all of it: any set of miners is paid
    at most κ × the verified burn (in USD), which is less than the burn."""
    leaves = tuple(lease_leaf(n, period=1, uid=uid, pub=uid, amount=a, rail=r) for n, (uid, r, a) in enumerate(amounts))
    rail_burns = [RailBurn(r, rao, uusd) for r, (rao, uusd) in zip(Rail, burns, strict=True)]
    devices = {device_pub(uid): dev(uid) for uid in range(8)}
    result = run([PeriodLedger(1, PeriodVerdict.GOOD, leaves, {r.value: c for r, c in zip(Rail, claims, strict=True)})],
                 devices, rail_burns, price=price, dev_network=True, emission=10**13)
    paid = sum((result.alloc_rao.get(uid, Fraction(0)) for uid in coalition), Fraction(0))
    total_burn_uusd = sum(b.uusd for b in rail_burns)
    assert usd_worth(paid, price) <= Fraction(19, 20) * total_burn_uusd
    assert result.total_alloc_rao <= min(sum(b.rao for b in rail_burns), Fraction(9, 10) * 10**13)
