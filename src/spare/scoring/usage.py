"""Usage pay: score, per-miner caps, the usage pool, water-filling and refund debts (docs/ARCHITECTURE.md §10.3-6).

* Score ``S_m = Σ amount × dw(class)`` over the lease leaves of eligible, ungated devices in GOOD periods: card leaves
  of the card periods (the window shifted back by :func:`~spare.protocol.ledger.card_usage_delay`), the other rails'
  leaves of the window.
* Card is scaled leaf by leaf (lead decision N.5): every burn naming a miner covers the periods its header listing
  names, with coverage ``min(1, burn / (β × the miner's gross card lease revenue in the GOOD periods of its range))``;
  a card leaf earns ``coverage × amount`` of the best burn covering its period (none: nothing). Pooled rails (gamma,
  fake): ``s_rail = min(1, verified_burn_rail / (β_rail × claimed_rail))``.
* Cap ``C_m = Σ_pooled κ_rail × β_rail × s_rail × amount_m,rail + κ_card × β_card × Σ_card leaves coverage × amount``
  (micro-USD, converted to rao at TAO/USD).
* Pool ``U = min(Σ verified burn in rao, u_max × E)``.
* ``U`` is water-filled by ``S`` under the caps. What no cap can absorb stays unallocated: usage is never
  normalized up.
* Refunds are debts (:mod:`spare.scoring.refunds`): ``κ_card × β_card × debt`` is deducted from the debtors' weight
  (:func:`spare.scoring.weights.combine_weights`).

Why a coalition cannot profit: a card burn's coverage times the revenue of its range is at most what it burned
divided by β, and the card leaves it scales are part of that revenue (the inputs are refused otherwise), so each
leaf counted under the best burn covering it still leaves ``β × Σ coverage × amount ≤`` the burns naming the miner:
any set of miners is paid at most ``κ ×`` the card burns naming its own hotkeys, and a miner nobody burned for earns
nothing on card. On a pooled rail ``claimed_rail`` is never below the amounts paid on, so any set of miners gets at
most ``κ × verified_burn_rail``. Either way the usage reward stays below ``κ × burn < burn`` in USD terms. Demand
weights only move pay *within* those caps.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from fractions import Fraction
from typing import TypeVar

from ..config import Economics
from ..crypto import canonical
from ..protocol.common import RAO_PER_TAO
from ..protocol.ledger import LeafKind, LedgerLeaf, Rail, leaf_sort_key
from ..protocol.status import PeriodVerdict
from .demand import weight_of
from .exact import ONE, ZERO, to_fraction
from .inputs import CardBurn, PeriodLedger, RailBurn
from .refunds import Debtor

logger = logging.getLogger(__name__)

K = TypeVar("K", int, str)
CARD = Rail.CARD.value


@dataclass(frozen=True)
class UsageDevice:
    """An eligible device whose phone passed the reliability gate, i.e. one that may earn usage pay."""

    uid: int
    miner_hotkey: str
    demand_class: str


@dataclass(frozen=True)
class UsageResult:
    """Usage pay for the window. Every mapping is sorted and keyed by uid (or rail name; the debts by
    :data:`~spare.scoring.refunds.Debtor`).

    ``rail_scales`` holds the pooled rails' scales, ``miner_scales`` each miner's scale per rail it has an amount on
    (card: its card pay over its card amount). ``debts_uusd`` are the refunds charged in the window and ``debts_rao``
    what they cost as usage pay.
    """

    pool_rao: Fraction
    scores: Mapping[int, Fraction]
    caps_rao: Mapping[int, Fraction]
    alloc_rao: Mapping[int, Fraction]
    amounts_uusd: Mapping[int, int]
    rail_scales: Mapping[str, Fraction]
    miner_scales: Mapping[int, Mapping[str, Fraction]]
    debts_uusd: Mapping[Debtor, Fraction]
    debts_rao: Mapping[Debtor, Fraction]
    notes: tuple[str, ...]

    @property
    def total_alloc_rao(self) -> Fraction:
        return sum(self.alloc_rao.values(), ZERO)


def counted_rails(economics: Economics, dev_network: bool) -> tuple[str, ...]:
    """Rails whose leaves and burns count: every configured rail, ``fake`` only on dev networks."""
    return tuple(sorted(r for r in economics.rails if dev_network or r != Rail.FAKE.value))


def rail_scale(burn_uusd: Fraction | int, claimed_uusd: Fraction | int, beta: Fraction) -> Fraction:
    """``min(1, burn / (β × claimed))``; zero when nothing was claimed."""
    if claimed_uusd <= 0:
        return ZERO
    return min(ONE, Fraction(burn_uusd) / (beta * claimed_uusd))


def usage_pool(burn_rao: Fraction | int, emission_rao: Fraction | int, u_max: Fraction) -> Fraction:
    """``U = min(verified burn, u_max × E)`` in rao."""
    return min(Fraction(burn_rao), u_max * emission_rao)


def water_fill(pool: Fraction, scores: Mapping[K, Fraction], caps: Mapping[K, Fraction]) -> dict[K, Fraction]:
    """Split ``pool`` in proportion to ``scores``, never giving anyone more than its cap.

    Whatever the capped participants cannot take is passed on to the others in proportion to their
    scores; what nobody can take stays unallocated. Keys with a zero score or zero cap get nothing.
    Exact: the total equals ``min(pool, Σ caps of keys with a positive score)``.
    """
    alloc: dict[K, Fraction] = {k: ZERO for k in sorted(scores)}
    active = [k for k in sorted(scores) if scores[k] > 0 and caps.get(k, ZERO) > 0]
    remaining = max(pool, ZERO)
    while active and remaining > 0:
        total = sum((scores[k] for k in active), ZERO)
        saturated = [k for k in active if remaining * scores[k] >= caps[k] * total]
        if not saturated:
            for k in active:
                alloc[k] = remaining * scores[k] / total
            break
        for k in saturated:
            alloc[k] = caps[k]
            remaining -= caps[k]
        done = set(saturated)
        active = [k for k in active if k not in done]
    return alloc


def _leaf_order(leaf: LedgerLeaf) -> tuple[tuple[str, int, int], bytes]:
    """Ledger order, then canonical bytes, so even malformed repeats sort the same on every validator."""
    return leaf_sort_key(leaf), canonical.dumps(leaf)


def good_period_leaves(periods: Iterable[PeriodLedger]) -> tuple[list[LedgerLeaf], list[str]]:
    """Leaves of GOOD periods in (period, leaf order), each lease leaf or adjustment counted once."""
    leaves: list[LedgerLeaf] = []
    notes: list[str] = []
    seen: set[tuple[str, int]] = set()
    for p in sorted(periods, key=lambda p: p.period):
        if p.verdict is not PeriodVerdict.GOOD:
            notes.append(f"period {p.period} pays no usage: {p.verdict.value}")
            continue
        for leaf in sorted(p.leaves, key=_leaf_order):
            key = (leaf.lease_id, leaf.adj_seq)
            if key in seen:
                notes.append(f"period {p.period}: repeated leaf {leaf.lease_id}/{leaf.adj_seq} ignored")
                continue
            seen.add(key)
            leaves.append(leaf)
    return leaves, notes


def claimed_revenue(periods: Iterable[PeriodLedger], rails: Iterable[str]) -> dict[str, int]:
    """Header-claimed revenue per rail, summed over GOOD periods."""
    good = [p for p in periods if p.verdict is PeriodVerdict.GOOD]
    return {rail: sum(p.revenue_uusd.get(rail, 0) for p in good) for rail in sorted(rails)}


def card_coverage(burns: Iterable[CardBurn], beta: Fraction) -> dict[str, list[tuple[int, int, Fraction]]]:
    """Per miner hotkey, ``(first_period, last_period, coverage)`` of every burn naming it, coverage
    ``min(1, uusd / (β × revenue_uusd))``."""
    ranges: dict[str, list[tuple[int, int, Fraction]]] = defaultdict(list)
    for burn in sorted(burns, key=lambda b: (b.miner_hotkey, b.first_period, b.last_period, b.uusd, b.revenue_uusd)):
        ranges[burn.miner_hotkey].append((burn.first_period, burn.last_period,
                                          rail_scale(burn.uusd, burn.revenue_uusd, beta)))
    return dict(ranges)


def _covered(ranges: Mapping[str, list[tuple[int, int, Fraction]]], hotkey: str, period: int) -> Fraction:
    """The coverage of the best burn naming ``hotkey`` whose range holds ``period`` (zero without one)."""
    return max((cov for first, last, cov in ranges.get(hotkey, ()) if first <= period <= last), default=ZERO)


@dataclass(frozen=True)
class _Tally:
    amounts: dict[tuple[int, str], int]  # (uid, rail) → the lease amounts paid on
    card_pay: dict[int, Fraction]  # uid → Σ coverage × amount of its card leaves
    scores: dict[int, Fraction]
    notes: list[str]


def _tally(
    leaves: Iterable[LedgerLeaf], devices: Mapping[str, UsageDevice], dw: Mapping[str, Fraction],
    rails: tuple[str, ...], coverage: Mapping[str, list[tuple[int, int, Fraction]]],
) -> _Tally:
    amounts: dict[tuple[int, str], int] = defaultdict(int)
    card_pay: dict[int, Fraction] = defaultdict(Fraction)
    weighted: dict[int, Fraction] = defaultdict(Fraction)
    ignored_rails: set[str] = set()
    notes: list[str] = []
    for leaf in leaves:
        rail = leaf.rail.value
        if rail not in rails:
            ignored_rails.add(rail)
            continue
        dev = devices.get(leaf.device_pub)
        if dev is None:
            continue
        if leaf.miner_hotkey != dev.miner_hotkey:
            notes.append(f"leaf {leaf.lease_id} names hotkey {leaf.miner_hotkey}, device is bound elsewhere")
            continue
        amounts[(dev.uid, rail)] += leaf.amount_uusd
        if rail == CARD:
            card_pay[dev.uid] += _covered(coverage, leaf.miner_hotkey, leaf.period) * leaf.amount_uusd
        weighted[dev.uid] += leaf.amount_uusd * weight_of(dev.demand_class, dw)
    notes.extend(f"leaves on rail {rail} not counted" for rail in sorted(ignored_rails))
    return _Tally(amounts=dict(sorted(amounts.items())), card_pay=dict(sorted(card_pay.items())),
                  scores=dict(sorted(weighted.items())), notes=notes)


def _pooled_scales(
    tally: _Tally, claimed_header: Mapping[str, int], pooled: Mapping[str, RailBurn], economics: Economics,
    rails: Iterable[str],
) -> dict[str, Fraction]:
    scales: dict[str, Fraction] = {}
    for rail in rails:
        paid_on = sum(amount for (_, r), amount in tally.amounts.items() if r == rail)
        claimed = max(claimed_header.get(rail, 0), paid_on)
        burn = pooled[rail].uusd if rail in pooled else 0
        scales[rail] = rail_scale(burn, claimed, to_fraction(economics.rails[rail].beta))
    return scales


def _kappa_beta(economics: Economics, rail: str) -> Fraction:
    rail_econ = economics.rails[rail]
    return to_fraction(rail_econ.kappa) * to_fraction(rail_econ.beta)


def _caps_uusd(tally: _Tally, pooled_scales: Mapping[str, Fraction], economics: Economics) -> dict[int, Fraction]:
    caps: dict[int, Fraction] = defaultdict(Fraction)
    for (uid, rail), amount in tally.amounts.items():
        if rail != CARD:
            caps[uid] += _kappa_beta(economics, rail) * pooled_scales[rail] * amount
    for uid, pay in tally.card_pay.items():
        caps[uid] += _kappa_beta(economics, CARD) * pay
    return dict(sorted(caps.items()))


def _miner_scales(tally: _Tally, pooled_scales: Mapping[str, Fraction]) -> dict[int, dict[str, Fraction]]:
    """uid → rail → scale, for every rail the miner has an amount on (card: its card pay over its card amount)."""
    scales: dict[int, dict[str, Fraction]] = defaultdict(dict)
    for (uid, rail), amount in tally.amounts.items():
        if rail != CARD:
            scales[uid][rail] = pooled_scales[rail]
        elif amount > 0:
            scales[uid][rail] = tally.card_pay.get(uid, ZERO) / amount
    return dict(scales)


def compute_usage(
    *,
    periods: Iterable[PeriodLedger],
    card_periods: Iterable[PeriodLedger],
    devices: Mapping[str, UsageDevice],
    dw: Mapping[str, Fraction],
    burns: Iterable[RailBurn],
    card_burns: Iterable[CardBurn],
    debts_uusd: Mapping[Debtor, Fraction],
    economics: Economics,
    dev_network: bool,
    emission_rao: int,
    tao_usd_uusd: int | None,
    gateway_fraud: bool,
) -> UsageResult:
    """Usage pay for the window (steps 3-6 of §10).

    ``devices`` maps ``device_pub`` to the devices that may earn usage (eligible and past the gate). ``periods`` give
    the window's leaves of every rail but card, ``card_periods`` the card leaves (scaled by ``card_burns``).
    ``debts_uusd`` are the refunds charged in the window (:func:`spare.scoring.refunds.charge_refunds`).
    """
    periods = tuple(periods)
    rails = counted_rails(economics, dev_network)
    pooled_rails = [r for r in rails if r != CARD]
    burns = tuple(burns)
    card_burns = tuple(card_burns) if CARD in rails else ()
    notes: list[str] = [f"burn on rail {r} not counted"
                        for r in sorted({b.rail.value for b in burns}) if r not in pooled_rails]
    pooled = {b.rail.value: b for b in burns if b.rail.value in pooled_rails}

    window_leaves, leaf_notes = good_period_leaves(periods)
    card_leaves, card_notes = good_period_leaves(card_periods)
    notes.extend(leaf_notes)
    notes.extend(f"card {note}" for note in card_notes)
    leaves = [leaf for leaf in window_leaves if leaf.kind is LeafKind.LEASE and leaf.rail is not Rail.CARD]
    leaves += [leaf for leaf in card_leaves if leaf.kind is LeafKind.LEASE and leaf.rail is Rail.CARD]
    coverage = card_coverage(card_burns, to_fraction(economics.rails[CARD].beta)) if CARD in rails else {}
    tally = _tally(leaves, devices, dw, rails, coverage)
    notes.extend(tally.notes)

    pooled_scales = _pooled_scales(tally, claimed_revenue(periods, pooled_rails), pooled, economics, pooled_rails)
    caps_uusd = _caps_uusd(tally, pooled_scales, economics)
    debts = {key: d for key, d in sorted(debts_uusd.items()) if d > 0} if CARD in rails else {}
    if tao_usd_uusd:
        caps_rao = {uid: cap * RAO_PER_TAO / tao_usd_uusd for uid, cap in caps_uusd.items()}
        debts_rao = {key: _kappa_beta(economics, CARD) * d * RAO_PER_TAO / tao_usd_uusd for key, d in debts.items()}
    else:
        notes.append("no TAO/USD price: usage caps and debts are zero")
        caps_rao = {uid: ZERO for uid in caps_uusd}
        debts_rao = {}

    if gateway_fraud:
        notes.append("gateway fraud proven: usage pool is zero and refunds charge nobody for the window")
        pool = ZERO
        debts_rao = {}
    else:
        burned = sum(b.rao for b in pooled.values()) + sum(b.rao for b in card_burns)
        pool = usage_pool(burned, emission_rao, to_fraction(economics.u_max))

    alloc = water_fill(pool, tally.scores, caps_rao)
    amounts: dict[int, int] = defaultdict(int)
    for (uid, _), amount in tally.amounts.items():
        amounts[uid] += amount
    logger.debug("usage pool %s rao, allocated %s rao", pool, sum(alloc.values(), ZERO))
    return UsageResult(
        pool_rao=pool,
        scores=tally.scores,
        caps_rao=caps_rao,
        alloc_rao={uid: a for uid, a in sorted(alloc.items())},
        amounts_uusd=dict(sorted(amounts.items())),
        rail_scales=pooled_scales,
        miner_scales=_miner_scales(tally, pooled_scales),
        debts_uusd=debts,
        debts_rao=debts_rao,
        notes=tuple(notes),
    )
