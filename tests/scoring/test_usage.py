"""Usage scores, rail scales, caps, the pool and water-filling."""

from __future__ import annotations

from fractions import Fraction

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from spare.protocol.ledger import Rail
from spare.protocol.status import PeriodVerdict
from spare.scoring import (
    PeriodLedger,
    RailBurn,
    ScoringInputError,
    ScoringInputs,
    UsageDevice,
    compute_usage,
    rail_scale,
    usage_pool,
    validate_inputs,
    water_fill,
)

from .builders import ECON, RAO, adjustment_leaf, device_pub, hotkey, lease_leaf, usd_worth

PRICE = 400_000_000  # $400 per TAO


def dev(uid: int, cls: str = "pixel-8a") -> UsageDevice:
    return UsageDevice(uid=uid, miner_hotkey=hotkey(uid), demand_class=cls)


def run(periods, devices, burns, *, dw=None, emission=RAO, price=PRICE, dev_network=False, fraud=False, uids=None):  # noqa: ANN001, ANN202
    known = {d.miner_hotkey: d.uid for d in devices.values()} | (uids or {})
    return compute_usage(periods=periods, devices=devices, uids=known, dw=dw or {}, burns=burns, economics=ECON,
                         dev_network=dev_network, emission_rao=emission, tao_usd_uusd=price, gateway_fraud=fraud)


def card_burn(uid: int, uusd: int, price: int = PRICE) -> RailBurn:
    """The buyback coldkey's burns naming ``hotkey(uid)``, worth ``uusd``."""
    return RailBurn(Rail.CARD, uusd * RAO // price, uusd, miner_hotkey=hotkey(uid))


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


def test_net_refunds_become_a_debt() -> None:
    """Refunds beyond the window's revenue pay nothing and leave a debt of κ × β × the rest (what that revenue could
    have earned), in USD and in rao at the window's price."""
    periods = [PeriodLedger(1, PeriodVerdict.GOOD, (
        lease_leaf(1, period=1, uid=1, pub=1, amount=1_000_000),
        adjustment_leaf(1, period=1, uid=1, pub=1, amount=-5_000_000),
    ))]
    result = run(periods, {device_pub(1): dev(1)}, [card_burn(1, 10**9)])
    assert result.amounts_uusd == {1: 0}
    assert result.scores == {1: 0}
    assert result.total_alloc_rao == 0
    assert result.debts_uusd == {1: 4_000_000}
    assert result.debts_rao == {1: Fraction(19, 25) * 4_000_000 * RAO / PRICE}  # κβ = 0.95 × 0.8
    assert run(periods, {device_pub(1): dev(1)}, [card_burn(1, 10**9)], price=None).debts_rao == {}
    assert run(periods, {device_pub(1): dev(1)}, [card_burn(1, 10**9)], fraud=True).debts_rao == {}


def test_refunds_count_against_a_miner_whose_device_cannot_earn() -> None:
    """A chargeback weeks later lands when the phone is unplugged or gated: the refund still counts against its
    miner (by hotkey); the lease leaves of such a device still earn nothing."""
    periods = [PeriodLedger(1, PeriodVerdict.GOOD, (
        lease_leaf(2, period=1, uid=1, pub=1, amount=3_000_000),
        adjustment_leaf(1, period=1, uid=1, pub=1, amount=-5_000_000),
    ))]
    result = run(periods, {}, [card_burn(1, 10**9)], uids={hotkey(1): 1})
    assert result.debts_uusd == {1: 5_000_000} and result.total_alloc_rao == 0
    unknown = run(periods, {}, [card_burn(1, 10**9)])  # a hotkey without a uid owes nothing here
    assert unknown.debts_uusd == {} and unknown.debts_rao == {}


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


# --- per-miner card burns -----------------------------------------------------------------------------------


def test_card_scale_is_per_miner() -> None:
    """Honest renters pay $100 on H's phone and the owner burns $80 naming H. The gateway also writes $900 of card
    leaves for a colluding miner C and burns nothing naming C. C earns nothing and H keeps its full $76 (with one
    pooled scale C would take $68.40 and H fall to $7.60)."""
    chunk = 50_000_000  # $50 a leaf
    honest = [lease_leaf(1 + i, period=1, uid=1, pub=1, amount=chunk) for i in range(2)]
    fabricated = [lease_leaf(100 + i, period=1, uid=2, pub=2, amount=chunk) for i in range(18)]
    periods = [PeriodLedger(1, PeriodVerdict.GOOD, tuple(honest + fabricated), {"card": 1_000_000_000})]
    result = run(periods, {device_pub(1): dev(1), device_pub(2): dev(2)}, [card_burn(1, 80_000_000)], emission=10**15)
    assert usd_worth(result.alloc_rao[1], PRICE) == 76_000_000
    assert result.alloc_rao[2] == 0 and result.caps_rao[2] == 0
    assert result.miner_scales == {1: {"card": 1}, 2: {"card": 0}}
    assert "card" not in result.rail_scales  # attributed rails have no pooled scale
    alone = run([PeriodLedger(1, PeriodVerdict.GOOD, tuple(honest), {"card": 100_000_000})],
                {device_pub(1): dev(1)}, [card_burn(1, 80_000_000)], emission=10**15)
    assert alone.alloc_rao[1] == result.alloc_rao[1]


def test_card_claims_count_every_leaf_of_the_miner() -> None:
    """The miner's claimed card revenue is the net of all its card leaves, also those of devices that cannot
    earn, so a burn for revenue on a gated phone is not spent on another phone's leases."""
    periods = [PeriodLedger(1, PeriodVerdict.GOOD, (lease_leaf(1, period=1, uid=1, pub=1, amount=10_000_000),
                                                    lease_leaf(2, period=1, uid=1, pub=3, amount=30_000_000)))]
    result = run(periods, {device_pub(1): dev(1)}, [card_burn(1, 8_000_000)], emission=10**15)
    assert result.miner_scales[1]["card"] == Fraction(1, 4)  # 8 / (0.8 × 40)
    assert result.amounts_uusd == {1: 10_000_000}


def test_a_rail_is_pooled_or_per_miner() -> None:
    inputs = ScoringInputs(economics=ECON, dev_network=False, current_attest_period=1, miner_emission_rao=1,
                           tao_usd_uusd=PRICE, burns=(RailBurn(Rail.CARD, 1, 1), card_burn(1, 1)))
    with pytest.raises(ScoringInputError, match="pooled burn and burns for miners"):
        validate_inputs(inputs)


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
    if rail is Rail.CARD:  # card burns name the miner they were made for
        burns = [card_burn(1, int(coalition_burn), price)]
        burns += [card_burn(10 + i, int(beta * a * honest_burn_share), price) for i, a in enumerate(honest)]
    else:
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
    card_burns=st.dictionaries(st.integers(0, 7), st.tuples(st.integers(0, 10**10), st.integers(0, 200_000_000)),
                               max_size=8),
    pooled_burns=st.lists(st.tuples(st.integers(0, 10**10), st.integers(0, 200_000_000)), min_size=2, max_size=2),
    claims=st.lists(st.integers(0, 200_000_000), min_size=3, max_size=3),
    price=st.integers(1_000_000, 2_000_000_000),
    coalition=st.sets(st.integers(0, 7)),
)
def test_any_coalition_gets_at_most_kappa_times_its_burn(
    amounts: list[tuple[int, Rail, int]], card_burns: dict[int, tuple[int, int]], pooled_burns: list[tuple[int, int]],
    claims: list[int], price: int, coalition: set[int],
) -> None:
    """Card burns name the miner they were made for, so any set of miners is paid at most κ × the card burns naming
    its own hotkeys plus κ × the pooled (gamma, fake) burns, which is less than that burn."""
    leaves = tuple(lease_leaf(n, period=1, uid=uid, pub=uid, amount=a, rail=r) for n, (uid, r, a) in enumerate(amounts))
    burns = [RailBurn(Rail.CARD, rao, uusd, miner_hotkey=hotkey(uid)) for uid, (rao, uusd) in card_burns.items()]
    burns += [RailBurn(r, rao, uusd) for r, (rao, uusd) in zip((Rail.FAKE, Rail.GAMMA), pooled_burns, strict=True)]
    devices = {device_pub(uid): dev(uid) for uid in range(8)}
    result = run([PeriodLedger(1, PeriodVerdict.GOOD, leaves, {r.value: c for r, c in zip(Rail, claims, strict=True)})],
                 devices, burns, price=price, dev_network=True, emission=10**13)
    paid = sum((result.alloc_rao.get(uid, Fraction(0)) for uid in coalition), Fraction(0))
    own_card = sum(uusd for uid, (_, uusd) in card_burns.items() if uid in coalition)
    assert usd_worth(paid, price) <= Fraction(19, 20) * (own_card + sum(uusd for _, uusd in pooled_burns))
    if not own_card:  # nobody burned for the coalition's card revenue: it earns nothing there
        card_only = run([PeriodLedger(1, PeriodVerdict.GOOD, tuple(x for x in leaves if x.rail is Rail.CARD))],
                        devices, burns, price=price, dev_network=True, emission=10**13)
        assert all(card_only.alloc_rao.get(uid, 0) == 0 for uid in coalition)
    assert result.total_alloc_rao <= min(sum(b.rao for b in burns), Fraction(9, 10) * 10**13)


@settings(max_examples=200)
@given(
    honest=st.lists(st.tuples(st.integers(1, 40_000_000), st.fractions(min_value=0, max_value=2)), min_size=1,
                    max_size=4),
    fabricated=st.lists(st.integers(1, 50_000_000), min_size=1, max_size=6),
    price=st.integers(1_000_000, 2_000_000_000),
    emission=st.integers(10**6, 10**13),
)
def test_a_coalition_without_own_burn_takes_nothing_from_honest_miners(
    honest: list[tuple[int, Fraction]], fabricated: list[int], price: int, emission: int,
) -> None:
    """Card revenue the gateway invents for a coalition, with no burn naming the coalition, earns the coalition
    nothing and leaves every honest miner's allocation exactly as it was."""
    honest_leaves = [lease_leaf(1 + i, period=1, uid=10 + i, pub=10 + i, amount=a) for i, (a, _) in enumerate(honest)]
    fake_leaves = [lease_leaf(100 + i, period=1, uid=1 + i % 2, pub=1 + i % 2, amount=a)
                   for i, a in enumerate(fabricated)]
    burns = [card_burn(10 + i, int(Fraction(4, 5) * a * share), price) for i, (a, share) in enumerate(honest)]
    devices = {device_pub(uid): dev(uid) for uid in (1, 2, *range(10, 10 + len(honest)))}

    def alloc(leaves: list) -> dict[int, Fraction]:  # type: ignore[type-arg]
        claimed = {"card": sum(x.amount_uusd for x in leaves)}
        return run([PeriodLedger(1, PeriodVerdict.GOOD, tuple(leaves), claimed)], devices, burns, price=price,
                   emission=emission).alloc_rao

    clean, attacked = alloc(honest_leaves), alloc(honest_leaves + fake_leaves)
    assert attacked.get(1, 0) == 0 and attacked.get(2, 0) == 0
    assert {uid: a for uid, a in attacked.items() if uid >= 10} == clean
