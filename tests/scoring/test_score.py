"""End-to-end worked example of score() with hand-computed numbers, plus input validation."""

from __future__ import annotations

from dataclasses import replace
from fractions import Fraction

import pytest

from spare.protocol.ledger import DemandStat, Rail
from spare.protocol.status import MinerScore, PeriodVerdict, ProbeOutcome, RejectReason
from spare.scoring import (
    DEBT_LOOKBACK_WINDOWS,
    DeviceRecord,
    DeviceSetCommit,
    HiddenJobResult,
    MinerBreakdown,
    PeriodLedger,
    RailBurn,
    Refund,
    ScoringInputError,
    ScoringInputs,
    score,
)

from .builders import (
    CUR,
    ECON,
    HOUR_MS,
    RAO,
    admitted,
    card_burn,
    device_id,
    device_pub,
    hotkey,
    jobs,
    lease_leaf,
    probes,
    record,
    refund,
)

OK, BAD, TIMEOUT, UNKNOWN = ProbeOutcome.OK, ProbeOutcome.BAD_SIG, ProbeOutcome.TIMEOUT, ProbeOutcome.UNKNOWN
PRICE = 400_000_000  # $400 per TAO
WINDOW = frozenset({CUR - 2, CUR - 1, CUR})


def worked_inputs() -> ScoringInputs:
    """Four miners and the owner.

    Every phone is admitted for all of the GOOD period 100 (time 1); probes count only there.

    uid 1: device 1 (pixel-8a), 1 passed job (r = 10/11), probes 3/4, earned $10 by card in a GOOD period
           and $50 in a LATE period; a burn of $4 names it for its $10 of period 100 (coverage 1/2).
    uid 2: device 2 (pixel-9), 1 pass + 1 fail (r = 5/6 < 0.9: gated), probes 2/2, earned $5 (burned $2 for it).
    uid 3: device 3 (pixel-9), no jobs (r = 9/10, new-device factor 1/2), probes 1/2.
    uid 4: device 4 is the same phone as device 1 with a shorter commitment run (duplicate) and device 5
           has a stale bundle.
    uid 0: the owner's own device, never scored (reported with OWNER_HOTKEY).
    """
    devices = (
        record(0, uid=0),
        record(1, uid=1, dev_id=1, periods=WINDOW),
        record(2, uid=2, cls="pixel-9"),
        record(3, uid=3, cls="pixel-9"),
        record(4, uid=4, dev_id=1, periods=WINDOW),
        record(5, uid=4, periods=frozenset({CUR - 3})),
    )
    commits = tuple(DeviceSetCommit(hotkey(1), p, p * 100, frozenset({device_pub(1)})) for p in WINDOW) + tuple(
        DeviceSetCommit(hotkey(4), p, p * 100 + 1, frozenset({device_pub(4)})) for p in (CUR - 1, CUR)
    )
    probe_list = (
        probes(1, [OK, OK, OK, TIMEOUT, UNKNOWN, UNKNOWN], period=100)
        + probes(1, [TIMEOUT], period=101, start=50)  # a LATE period: not counted
        + probes(2, [OK, OK], period=100)
        + probes(3, [OK, BAD], period=100)
        + probes(4, [OK] * 5, period=100)
    )
    periods = (
        PeriodLedger(100, PeriodVerdict.GOOD, (
            lease_leaf(1, period=100, uid=1, pub=1, amount=10_000_000),
            lease_leaf(2, period=100, uid=2, pub=2, amount=5_000_000, cls="pixel-9"),
        ), {"card": 15_000_000}, HOUR_MS, tuple(admitted(pub) for pub in (1, 2, 3, 4))),
        PeriodLedger(101, PeriodVerdict.LATE_COMMIT, (lease_leaf(3, period=101, uid=1, pub=1, amount=50_000_000),),
                     {"card": 50_000_000}, HOUR_MS, (admitted(1),)),
    )
    return ScoringInputs(
        economics=ECON,
        dev_network=False,
        current_attest_period=CUR,
        miner_emission_rao=RAO,
        tao_usd_uusd=PRICE,
        devices=devices,
        device_set_commits=commits,
        hidden_jobs=tuple(jobs(1, [True]) + jobs(2, [True, False])),
        probes=tuple(probe_list),
        periods=periods,
        card_periods=periods,
        card_burns=(card_burn(1, 4_000_000, PRICE, periods=(100, 100), revenue=10_000_000),
                    card_burn(2, 2_000_000, PRICE, periods=(100, 100), revenue=5_000_000)),
        demand={
            "pixel-8a": (DemandStat(served_renters=2, unmet_renters=1), DemandStat(served_renters=1, unmet_renters=1)),
            "pixel-9": (DemandStat(served_renters=1, unmet_renters=0),),
        },
        owner_hotkey=hotkey(0),
    )


def test_worked_example_economics() -> None:
    result = score(worked_inputs())
    # Demand: pixel-8a has 3 renters in one period; 3 served + 2 unmet -> 1 + 0.5 * 2/5.
    assert result.demand_weights == {"pixel-8a": Fraction(6, 5), "pixel-9": 1}
    # Card: uid 1's burn of $4 covers its $10 of period 100 -> coverage 4 / (0.8 * 10) = 1/2.
    assert result.rail_scales == {"gamma": 0}
    assert {m.uid: m.burn_scales for m in result.miners}[1] == {"card": Fraction(1, 2)}
    # Pool = min(15e6 rao burned, 0.9 * 1e9) = 15e6. uid 1 cap = 0.95*0.8*0.5*$10 = $3.80 = 9.5e6 rao.
    assert result.usage_pool_rao == 15_000_000
    assert result.usage_alloc_rao == {1: 9_500_000}
    assert result.u_eff == Fraction(19, 2000)
    # Availability: 3/4*10/11 = 15/22, 1*5/6, 1/2*9/10*1/2 = 9/40 -> 900 : 1100 : 297 over 1320.
    rest = Fraction(1981, 2000)
    expected = {
        1: Fraction(19, 2000) + rest * Fraction(900, 2297),
        2: rest * Fraction(1100, 2297),
        3: rest * Fraction(297, 2297),
    }
    assert result.weights == {uid: float(w) for uid, w in expected.items()}
    assert "1 device(s) on the owner hotkey are never scored" in result.notes
    assert "period 101 pays no usage: late_commit" in result.notes


def test_worked_example_breakdown() -> None:
    result = score(worked_inputs())
    rows = {m.uid: m for m in result.miners}
    assert sorted(rows) == [0, 1, 2, 3, 4]
    assert result.weights is not None and 0 not in result.weights, "never pay the owner UID"

    owner = rows[0]
    assert (owner.verified_devices, owner.duplicate_devices, owner.rejected_devices) == (0, 0, 1)
    assert owner.weight == 0.0 and owner.usage_alloc_rao == 0 and owner.availability_score == 0
    assert [(v.ok, v.reasons) for v in owner.devices] == [(False, [RejectReason.OWNER_HOTKEY])]

    one = rows[1]
    assert (one.verified_devices, one.duplicate_devices, one.rejected_devices) == (1, 0, 0)
    assert (one.reliability, one.tests_passed, one.tests_total) == (Fraction(10, 11), 1, 1)
    assert (one.probes_ok, one.probes_total, one.uptime) == (3, 4, 1)
    assert not one.gated
    assert (one.usage_uusd, one.usage_score) == (10_000_000, 12_000_000)
    assert (one.usage_cap_rao, one.usage_alloc_rao) == (9_500_000, 9_500_000)
    assert (one.availability_score, one.availability_frac) == (Fraction(15, 22), Fraction(900, 2297))

    two = rows[2]
    assert two.gated and two.reliability == Fraction(5, 6) and (two.tests_passed, two.tests_total) == (1, 2)
    assert two.usage_uusd == 0 and two.usage_alloc_rao == 0, "a gated phone earns no usage"
    assert two.availability_score == Fraction(5, 6)

    three = rows[3]
    assert three.gated and three.reliability == Fraction(9, 10) and three.availability_score == Fraction(9, 40)

    four = rows[4]
    assert (four.verified_devices, four.duplicate_devices, four.rejected_devices) == (0, 1, 1)
    assert four.weight == 0.0 and four.probes_total == 0
    verdicts = {v.device_pub: v for v in four.devices}
    assert verdicts[device_pub(4)].reasons == [RejectReason.DUPLICATE]
    assert verdicts[device_pub(5)].reasons == [RejectReason.STALE_BUNDLE]
    assert not verdicts[device_pub(4)].ok


def test_worked_example_status_rows() -> None:
    result = score(worked_inputs())
    rows = result.miner_scores()
    assert all(isinstance(r, MinerScore) for r in rows)
    assert [r.uid for r in rows] == [0, 1, 2, 3, 4]
    assert rows[0].weight == 0.0 and rows[0].devices[0].reasons == [RejectReason.OWNER_HOTKEY]
    assert rows[1].usage_alloc_rao == 9_500_000
    assert rows[1].weight == result.weights[1]  # type: ignore[index]
    assert rows[1].devices[0].ok


def test_owner_devices_take_no_part_in_dedupe() -> None:
    """The owner's copy of a phone never makes a miner's device a duplicate, and keeps its own reasons."""
    base = worked_inputs()
    owner_copy = record(7, uid=0, dev_id=2, periods=frozenset({CUR - 3, CUR - 2, CUR - 1, CUR}),
                        reasons=(RejectReason.PATCH_AGE,))
    commits = (*base.device_set_commits,
               *(DeviceSetCommit(hotkey(0), p, p, frozenset({device_pub(7)})) for p in range(CUR - 3, CUR + 1)))
    result = score(replace(base, devices=(*base.devices, owner_copy), device_set_commits=commits))
    rows = {m.uid: m for m in result.miners}
    assert rows[2].verified_devices == 1 and rows[2].duplicate_devices == 0
    verdicts = {v.device_pub: v for v in rows[0].devices}
    assert verdicts[device_pub(7)].reasons == [RejectReason.OWNER_HOTKEY, RejectReason.PATCH_AGE]
    assert verdicts[device_pub(0)].reasons == [RejectReason.OWNER_HOTKEY]
    assert result.weights == score(base).weights
    assert "2 device(s) on the owner hotkey are never scored" in result.notes


def test_without_owner_hotkey_nobody_is_rejected_as_owner() -> None:
    result = score(replace(worked_inputs(), owner_hotkey=None))
    assert all(RejectReason.OWNER_HOTKEY not in v.reasons for m in result.miners for v in m.devices)
    assert result.weights is not None and 0 in result.weights


def test_dev_network_counts_fake_rail() -> None:
    base = worked_inputs()
    fake_leaf = lease_leaf(9, period=100, uid=1, pub=1, amount=10_000_000, rail=Rail.FAKE)
    period = replace(base.periods[0], leaves=(*base.periods[0].leaves, fake_leaf),
                     revenue_uusd={"card": 15_000_000, "fake": 10_000_000})
    burns = (*base.burns, RailBurn(Rail.FAKE, rao=20_000_000, uusd=8_000_000))
    off = score(replace(base, periods=(period, base.periods[1]), burns=burns))
    on = score(replace(base, periods=(period, base.periods[1]), burns=burns, dev_network=True))
    assert off.usage_alloc_rao == {1: 9_500_000}
    # fake: s = 8 / (0.8 * 10) = 1, cap 0.95 * 0.8 * $10 = $7.60 = 19e6 rao; pool now 35e6 rao.
    assert on.usage_alloc_rao == {1: 28_500_000}


def test_nothing_eligible_sets_no_weights() -> None:
    base = worked_inputs()
    stale = tuple(replace(d, verified_attest_periods=frozenset()) for d in base.devices)
    result = score(replace(base, devices=stale))
    assert result.weights is None
    assert result.u_eff == 0
    assert "no eligible device: no weights" in result.notes


def test_bad_period_zeroes_only_itself() -> None:
    base = worked_inputs()
    good_late = replace(base.periods[1], verdict=PeriodVerdict.GOOD)
    burns = (card_burn(1, 48_000_000, PRICE, periods=(100, 101)),)  # covers both periods' $60 exactly

    def with_periods(*periods: PeriodLedger) -> ScoringInputs:
        return replace(base, periods=periods, card_periods=periods, card_burns=burns)

    both = score(with_periods(base.periods[0], good_late))
    assert both.usage_alloc_rao[1] > 9_500_000, "the second period adds usage once it is GOOD"
    first_bad = score(with_periods(replace(base.periods[0], verdict=PeriodVerdict.FORKED), good_late))
    assert first_bad.usage_alloc_rao[1] > 0, "a bad period does not zero the rest of the window"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda i: replace(i, devices=(*i.devices, i.devices[1])), "duplicate device_pub"),
        (lambda i: replace(i, hidden_jobs=(*i.hidden_jobs, i.hidden_jobs[0])), "hidden-job lease_id"),
        (lambda i: replace(i, probes=(*i.probes, i.probes[0])), "probe nonce"),
        (lambda i: replace(i, burns=(RailBurn(Rail.GAMMA, 1, 1),) * 2), "burn rail"),
        (lambda i: replace(i, burns=(RailBurn(Rail.CARD, 1, 1),)), "card burns name the miner"),
        (lambda i: replace(i, burns=(RailBurn(Rail.GAMMA, -1, 0),)), "negative burn"),
        (lambda i: replace(i, card_burns=(card_burn(1, 4_000_000, PRICE, periods=(100, 100), revenue=9_999_999),)),
         "counts less revenue than its periods show"),
        (lambda i: replace(i, card_burns=(card_burn(1, 1, PRICE, periods=(5, 4)),)), "malformed card burn"),
        (lambda i: replace(i, refunds=(refund(1, period=1, uid=1, pub=1, amount=-1),) * 2), "duplicate refund"),
        (lambda i: replace(i, refunds=(refund(1, period=1, uid=1, pub=1, amount=1),)), "non-positive amount"),
        (lambda i: replace(i, hotkey_uids={hotkey(1): 9}), "another uid among the registered hotkeys"),
        (lambda i: replace(i, hotkey_uids={hotkey(77): 1}), "another uid among the registered hotkeys"),
        (lambda i: replace(i, hotkey_uids={hotkey(50): 50, hotkey(51): 50}), "duplicate registered uid"),
        (lambda i: replace(i, miner_emission_rao=-1), "emission"),
        (lambda i: replace(i, tao_usd_uusd=-5), "TAO/USD"),
        (lambda i: replace(i, current_attest_period=-1), "attestation period"),
        (lambda i: replace(i, periods=(*i.periods, i.periods[0])), "duplicate ledger period"),
        (lambda i: replace(i, periods=(replace(i.periods[0], period=7),)), "listed under 7"),
        (lambda i: replace(i, periods=(PeriodLedger(5, PeriodVerdict.GOOD, (), {"card": -1}),)), "negative claimed"),
        (lambda i: replace(i, periods=(PeriodLedger(5, PeriodVerdict.GOOD, up_ms=10, available=(admitted(1, 11),)),)),
         "admitted longer than the gateway ran"),
        (lambda i: replace(i, periods=(PeriodLedger(5, PeriodVerdict.GOOD, up_ms=10,
                                                    available=(admitted(1, 5), admitted(1, 6))),)), "two entries"),
    ],
)
def test_contradictory_inputs_raise(change, message: str) -> None:  # noqa: ANN001
    with pytest.raises(ScoringInputError, match=message):
        score(change(worked_inputs()))


def test_uid_with_two_hotkeys_raises() -> None:
    base = worked_inputs()
    clash = replace(record(9, uid=1), miner_hotkey=hotkey(77))
    with pytest.raises(ScoringInputError, match="uid 1 appears with two hotkeys"):
        score(replace(base, devices=(*base.devices, clash)))
    with pytest.raises(ScoringInputError, match="appears with two uids"):
        score(replace(base, devices=(*base.devices, replace(record(9, uid=1), uid=55))))
    with pytest.raises(ScoringInputError, match="negative uid"):
        score(replace(base, devices=(replace(record(9, uid=1), uid=-1, miner_hotkey=hotkey(66)),)))


def test_hidden_jobs_follow_the_phone_across_hotkeys() -> None:
    base = worked_inputs()
    moved = replace(base, devices=tuple(
        replace(d, miner_hotkey=hotkey(8), uid=8) if d.device_pub == device_pub(3) else d for d in base.devices
    ), hidden_jobs=(*base.hidden_jobs, HiddenJobResult("ls_" + "e" * 24, device_id(3), True)))
    rows = {m.uid: m for m in score(moved).miners}
    assert rows[8].reliability == Fraction(10, 11) and rows[8].tests_passed == 1


# --- refunds -------------------------------------------------------------------------------------------------


def refund_window(*, refund_uusd: int = 0, honest_burn_uusd: int = 80_000_000, **changes: object) -> ScoringInputs:
    """Honest miner 1 earns $100 by card and the owner burns $80 naming it. Miner 2 earns nothing in the window; with
    ``refund_uusd`` a chargeback of one of its earlier leases on its phone 2 lies in the debt lookback. Both phones are
    admitted all period."""
    leaves = (lease_leaf(1, period=1, uid=1, pub=1, amount=50_000_000),
              lease_leaf(2, period=1, uid=1, pub=1, amount=50_000_000))
    period = PeriodLedger(1, PeriodVerdict.GOOD, leaves, {"card": 100_000_000}, HOUR_MS, (admitted(1), admitted(2)))
    inputs = ScoringInputs(
        economics=ECON, dev_network=False, current_attest_period=CUR, miner_emission_rao=10**15, tao_usd_uusd=PRICE,
        devices=(record(1, uid=1), record(2, uid=2)), hidden_jobs=tuple(jobs(1, [True]) + jobs(2, [True])),
        probes=tuple(probes(1, [OK], period=1) + probes(2, [OK], period=1)), periods=(period,), card_periods=(period,),
        card_burns=(card_burn(1, honest_burn_uusd, PRICE),),
        refunds=(refund(7, period=1, uid=2, pub=2, amount=-refund_uusd),) if refund_uusd else (),
    )
    return replace(inputs, **changes)


def test_a_refund_of_one_miner_never_costs_another() -> None:
    """Buybacks burn gross revenue per miner, so another miner's chargeback neither lowers the honest miner's burn
    nor its usage pay: it keeps $76."""
    clean, refunded = score(refund_window()), score(refund_window(refund_uusd=50_000_000))
    paid = {m.uid: m.usage_alloc_rao * PRICE / RAO for m in refunded.miners}
    assert paid[1] == 76_000_000 and paid[2] == 0
    assert refunded.usage_alloc_rao == clean.usage_alloc_rao
    assert {m.uid: m.burn_scales for m in refunded.miners}[1] == {"card": 1}


def test_a_refunded_miner_pays_it_back_from_its_weight() -> None:
    """Each refund of the debt lookback charges 1/7 of itself per window (N.2): $50 charges miner 2 $50/7, a debt of
    0.95 × 0.8 × $50/7 as usage pay at $400 per TAO taken from its weight; miner 1 gets what miner 2 loses."""
    clean, refunded = score(refund_window()), score(refund_window(refund_uusd=50_000_000))
    assert clean.weights is not None and refunded.weights is not None
    two = {m.uid: m for m in refunded.miners}[2]
    debt = Fraction(50_000_000, DEBT_LOOKBACK_WINDOWS)
    assert (two.usage_debt_uusd, two.usage_debt_rao) == (debt, Fraction(19, 25) * debt * RAO / PRICE)
    lost = float(two.usage_debt_rao / 10**15)
    assert refunded.weights[2] == pytest.approx(clean.weights[2] - lost, rel=1e-9)
    assert refunded.weights[1] == pytest.approx(clean.weights[1] + lost, rel=1e-9)
    assert two.to_miner_score().usage_debt_uusd == 50_000_000 // 7


def test_a_refund_follows_its_phone_to_another_hotkey() -> None:
    """INC-ECO-6 (lead decision N.1): F earned with stolen cards on its phone, then moved the phone to a fresh hotkey F2
    (same device_id, new device_pub) before the chargebacks came; F no longer has a scored device. F is charged first
    and has no weight, so all of the refund passes to F2, which holds the phone now: F2's weight falls by the debt
    and the honest miner gets it."""
    phone = device_id(5)
    honest, f2 = record(1, uid=1), record(3, uid=3, dev_id=5)  # F2 attests the phone as device_pub(3)
    base = refund_window(devices=(honest, f2), hidden_jobs=tuple(jobs(1, [True]) + jobs(5, [True])),
                         probes=tuple(probes(1, [OK], period=1) + probes(3, [OK], period=1)),
                         periods=(replace(refund_window().periods[0], available=(admitted(1), admitted(3))),),
                         hotkey_uids={hotkey(1): 1, hotkey(2): 2, hotkey(3): 3})
    chargeback = refund(7, period=1, uid=2, pub=2, amount=-40_000_000)  # names F (uid 2) and its old device_pub(2)
    clean = score(base)
    moved = score(replace(base, refunds=(chargeback,), device_ids={device_pub(2): phone}))
    rows = {m.uid: m for m in moved.miners}
    assert rows[3].usage_debt_uusd == Fraction(40_000_000, 7) and 2 not in rows
    assert clean.weights is not None and moved.weights is not None
    assert moved.weights[3] == pytest.approx(clean.weights[3] - float(rows[3].usage_debt_rao / 10**15), rel=1e-9)
    assert moved.weights[1] > clean.weights[1]
    unplugged = score(replace(base, refunds=(chargeback,)))  # nobody holds the phone: F's uid owes it (no weight)
    assert unplugged.weights == clean.weights and unplugged.unrecovered_refunds == 0
    gone = score(replace(base, refunds=(chargeback,), hotkey_uids={hotkey(1): 1, hotkey(3): 3}))
    assert (gone.unrecovered_refunds, gone.unrecovered_refunds_uusd) == (1, 40_000_000)
    left = score(replace(base, refunds=(chargeback,), device_ids={device_pub(2): phone},  # F deregistered: F2 alone
                         hotkey_uids={hotkey(1): 1, hotkey(3): 3}))
    assert left.weights == moved.weights and left.unrecovered_refunds == 0


def test_a_debt_cannot_be_parked_on_a_throwaway_hotkey() -> None:
    """R4 E1 (amends N.1): F runs 10 phones; the one that served leases paid with stolen cards is charged back $700,
    a seventh of it per window (0.19 of the window's emission, more than one phone of 11 earns). F re-enrols that
    phone on a fresh hotkey F2. The debt used to follow the phone alone: F2 repaid at most its one phone's weight, the
    rest was forgiven, and F even gained weight. F is charged first now and repays all of it, exactly as if the phone
    had stayed; F2 gets none of what F loses."""
    emission = RAO  # 1 TAO of miner emission in the window ($400)
    fleet = tuple(record(p, uid=2) for p in range(20, 30))
    honest = record(1, uid=1)
    chargeback = refund(7, period=1, uid=2, pub=20, amount=-700_000_000)
    period = refund_window().periods[0]

    def window(devices: tuple[DeviceRecord, ...], pubs: list[int]) -> ScoringInputs:
        hidden = tuple(j for i in (1, *range(20, 30)) for j in jobs(i, [True]))
        p1 = replace(period, available=tuple(admitted(p) for p in pubs))
        return refund_window(devices=devices, hidden_jobs=hidden, periods=(p1,), card_periods=(p1,),
                             probes=tuple(x for p in pubs for x in probes(p, [OK], period=1)),
                             miner_emission_rao=emission, hotkey_uids={hotkey(1): 1, hotkey(2): 2, hotkey(3): 3})

    def lost(inputs: ScoringInputs, back: Refund) -> tuple[dict[int, float], dict[int, MinerBreakdown]]:
        """The weight each uid loses to the chargeback ``back``, and the charged window's rows."""
        clean, charged = score(inputs), score(replace(inputs, refunds=(back,)))
        assert clean.weights is not None and charged.weights is not None
        return ({uid: w - charged.weights[uid] for uid, w in clean.weights.items()},
                {m.uid: m for m in charged.miners})

    debt = Fraction(700_000_000, 7)
    debt_share = float(Fraction(19, 25) * debt * RAO / PRICE / emission)
    stay, _ = lost(window((honest, *fleet), [1, *range(20, 30)]), chargeback)
    assert stay[2] == pytest.approx(debt_share, rel=1e-9)
    parked = record(40, uid=3, dev_id=20)  # the same phone as device_pub(40) on F2 (uid 3); the other 9 stay on F
    moved = replace(window((honest, *fleet[1:], parked), [1, *range(21, 30), 40]),
                    device_ids={device_pub(20): device_id(20)})
    move, rows = lost(moved, chargeback)
    assert move[2] == pytest.approx(debt_share, rel=1e-9), "F repays all of it"
    assert move[3] == pytest.approx(0, abs=1e-12) and move[1] == pytest.approx(-debt_share, rel=1e-9)
    assert (rows[2].usage_debt_uusd, rows[3].usage_debt_uusd) == (debt, 0)
    # five times the chargeback is more than F's whole weight: the rest passes to the phone on F2
    move, rows = lost(moved, replace(chargeback, amount_uusd=5 * chargeback.amount_uusd))
    assert rows[2].weight < 1e-4 and rows[3].weight < 1e-4, "F and F2 keep the eligibility floor only"
    assert move[2] > stay[2] and move[3] > 0
    assert rows[2].usage_debt_uusd + rows[3].usage_debt_uusd == 5 * debt and rows[3].usage_debt_uusd > 0


def test_a_debt_beyond_one_windows_weight_is_repaid_over_the_lookback() -> None:
    """N.2: a refund worth more usage pay than the miner's weight in one window is charged 1/7 per window, so a miner
    with that weight in every window of the lookback repays all of it instead of having the rest forgiven."""
    refund_uusd, emission = 300_000_000, RAO  # one TAO of miner emission in the window
    clean = score(refund_window(miner_emission_rao=emission))
    owing = score(refund_window(refund_uusd=refund_uusd, miner_emission_rao=emission))
    assert clean.weights is not None and owing.weights is not None
    two = {m.uid: m for m in owing.miners}[2]
    whole = Fraction(19, 25) * refund_uusd * RAO / PRICE / emission  # the whole debt as a share of the window's pay
    assert whole > Fraction(clean.weights[2]), "the whole debt is more than one window's weight"
    taken = clean.weights[2] - owing.weights[2]
    assert taken == pytest.approx(float(whole / DEBT_LOOKBACK_WINDOWS), rel=1e-9)
    assert DEBT_LOOKBACK_WINDOWS * taken == pytest.approx(float(whole), rel=1e-9), "repaid in full over 7 windows"
    assert two.usage_debt_rao == whole * emission / DEBT_LOOKBACK_WINDOWS
