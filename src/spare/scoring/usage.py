"""Usage pay: score, per-miner caps, the usage pool, water-filling and refund debts (docs/ARCHITECTURE.md §10.3-6).

* Score ``S_m = Σ amount × dw(class)`` over leaves of GOOD periods: lease leaves of eligible, ungated devices,
  and every adjustment (refund) of the miner's leases, whatever its device's state.
* Scale of a rail whose burns name miners (card): ``s_rail,m = min(1, burn_rail,m / (β_rail × claimed_rail,m))``
  with ``claimed_rail,m`` the net of all of ``m``'s leaves on the rail, eligible or not. Pooled rails (gamma, fake):
  ``s_rail = min(1, verified_burn_rail / (β_rail × claimed_rail))``.
* Cap ``C_m = Σ_rail κ_rail × β_rail × s × amount_m,rail`` (micro-USD, converted to rao at TAO/USD), where
  ``amount_m,rail`` is the miner's net amount, at least 0.
* Pool ``U = min(Σ verified burn in rao, u_max × E)``.
* ``U`` is water-filled by ``S`` under the caps. What no cap can absorb stays unallocated: usage is never
  normalized up.
* A miner whose net amount on a rail is negative (refunds of earlier leases beyond its revenue in the window)
  owes it: ``κ_rail × β_rail × |net|`` (the most that revenue could have earned) is a debt deducted from its
  weight (:func:`spare.scoring.weights.combine_weights`).

Why a coalition cannot profit: on a rail whose burns name miners, ``claimed_rail,m`` is never below the amount the
scorer pays ``m`` on (lease amounts are never negative), so ``β × s_rail,m × amount_m ≤ burn_rail,m``: any set of
miners is paid at most ``κ ×`` the burns naming its own hotkeys, and a miner nobody burned for earns nothing there.
On a pooled rail ``claimed_rail`` is never below the amounts paid on, so any set of miners gets at most
``κ × verified_burn_rail``. Either way the usage reward stays below ``κ × burn < burn`` in USD terms. Demand weights
only move pay *within* those caps.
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
from .inputs import PeriodLedger, RailBurn

logger = logging.getLogger(__name__)

K = TypeVar("K", int, str)


@dataclass(frozen=True)
class UsageDevice:
    """An eligible device whose phone passed the reliability gate, i.e. one that may earn usage pay."""

    uid: int
    miner_hotkey: str
    demand_class: str


@dataclass(frozen=True)
class UsageResult:
    """Usage pay for the window. Every mapping is keyed by uid (or rail name) and sorted.

    ``rail_scales`` holds the pooled rails' scales, ``miner_scales`` each miner's scale per rail it has an amount
    on. ``debts_uusd`` are the miners' net-negative amounts and ``debts_rao`` what they owe as usage pay.
    """

    pool_rao: Fraction
    scores: Mapping[int, Fraction]
    caps_rao: Mapping[int, Fraction]
    alloc_rao: Mapping[int, Fraction]
    amounts_uusd: Mapping[int, int]
    rail_scales: Mapping[str, Fraction]
    miner_scales: Mapping[int, Mapping[str, Fraction]]
    debts_uusd: Mapping[int, int]
    debts_rao: Mapping[int, Fraction]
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


@dataclass(frozen=True)
class _Tally:
    net: dict[tuple[int, str], int]  # (uid, rail) → net amount paid on
    scores: dict[int, Fraction]
    claimed: dict[tuple[str, str], int]  # (hotkey, rail) → net of all the hotkey's leaves on the rail
    notes: list[str]

    @property
    def amounts(self) -> dict[tuple[int, str], int]:
        """(uid, rail) → the net amount, at least 0 (what caps are computed on)."""
        return {key: max(0, amount) for key, amount in self.net.items()}

    @property
    def debts(self) -> dict[tuple[int, str], int]:
        """(uid, rail) → how far the net amount is below 0 (refunds beyond the revenue)."""
        return {key: -amount for key, amount in self.net.items() if amount < 0}


def _tally(
    leaves: Iterable[LedgerLeaf], devices: Mapping[str, UsageDevice], uids: Mapping[str, int],
    dw: Mapping[str, Fraction], rails: tuple[str, ...],
) -> _Tally:
    net: dict[tuple[int, str], int] = defaultdict(int)
    weighted: dict[int, Fraction] = defaultdict(Fraction)
    claimed: dict[tuple[str, str], int] = defaultdict(int)
    ignored_rails: set[str] = set()
    notes: list[str] = []
    for leaf in leaves:
        rail = leaf.rail.value
        if rail not in rails:
            ignored_rails.add(rail)
            continue
        claimed[(leaf.miner_hotkey, rail)] += leaf.amount_uusd
        dev = devices.get(leaf.device_pub)
        if leaf.kind is LeafKind.ADJUSTMENT:  # a refund counts against the miner whatever its device's state
            uid = uids.get(leaf.miner_hotkey)
            if uid is None:
                continue
            cls = dev.demand_class if dev is not None and dev.miner_hotkey == leaf.miner_hotkey else leaf.demand_class
        else:
            if dev is None:
                continue
            if leaf.miner_hotkey != dev.miner_hotkey:
                notes.append(f"leaf {leaf.lease_id} names hotkey {leaf.miner_hotkey}, device is bound elsewhere")
                continue
            uid, cls = dev.uid, dev.demand_class
        net[(uid, rail)] += leaf.amount_uusd
        weighted[uid] += leaf.amount_uusd * weight_of(cls, dw)
    notes.extend(f"leaves on rail {rail} not counted" for rail in sorted(ignored_rails))
    return _Tally(
        net=dict(sorted(net.items())),
        scores={uid: max(ZERO, score) for uid, score in sorted(weighted.items())},
        claimed=dict(claimed),
        notes=notes,
    )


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


def _miner_scales(
    tally: _Tally, hotkeys: Mapping[int, str], pooled_scales: Mapping[str, Fraction],
    attributed: Mapping[tuple[str, str], RailBurn], economics: Economics,
) -> dict[int, dict[str, Fraction]]:
    """uid → rail → scale, for every rail the miner has an amount on."""
    attributed_rails = {rail for _, rail in attributed}
    scales: dict[int, dict[str, Fraction]] = defaultdict(dict)
    for uid, rail in tally.net:
        if rail in attributed_rails:
            hotkey = hotkeys[uid]
            burn = attributed[(hotkey, rail)].uusd if (hotkey, rail) in attributed else 0
            claimed = tally.claimed.get((hotkey, rail), 0)
            scales[uid][rail] = rail_scale(burn, claimed, to_fraction(economics.rails[rail].beta))
        else:
            scales[uid][rail] = pooled_scales[rail]
    return dict(scales)


def _kappa_beta(economics: Economics, rail: str) -> Fraction:
    rail_econ = economics.rails[rail]
    return to_fraction(rail_econ.kappa) * to_fraction(rail_econ.beta)


def _caps_uusd(tally: _Tally, scales: Mapping[int, Mapping[str, Fraction]], economics: Economics,
               ) -> dict[int, Fraction]:
    caps: dict[int, Fraction] = defaultdict(Fraction)
    for (uid, rail), amount in tally.amounts.items():
        caps[uid] += _kappa_beta(economics, rail) * scales[uid][rail] * amount
    return dict(sorted(caps.items()))


def _debt_pay_uusd(tally: _Tally, economics: Economics) -> dict[int, Fraction]:
    """uid → the usage pay its refunds beyond its revenue could have earned: ``Σ_rail κ × β × debt``."""
    pay: dict[int, Fraction] = defaultdict(Fraction)
    for (uid, rail), debt in tally.debts.items():
        pay[uid] += _kappa_beta(economics, rail) * debt
    return dict(sorted(pay.items()))


def compute_usage(
    *,
    periods: Iterable[PeriodLedger],
    devices: Mapping[str, UsageDevice],
    uids: Mapping[str, int],
    dw: Mapping[str, Fraction],
    burns: Iterable[RailBurn],
    economics: Economics,
    dev_network: bool,
    emission_rao: int,
    tao_usd_uusd: int | None,
    gateway_fraud: bool,
) -> UsageResult:
    """Usage pay for the window (steps 3-6 of §10).

    ``devices`` maps ``device_pub`` to the devices that may earn usage (eligible and past the gate), ``uids`` every
    scored miner's hotkey to its uid (refunds are charged to the miner by hotkey).
    """
    periods = tuple(periods)
    rails = counted_rails(economics, dev_network)
    burns = tuple(burns)
    notes: list[str] = [f"burn on rail {r} not counted"
                        for r in sorted({b.rail.value for b in burns}) if r not in rails]
    counted = [b for b in burns if b.rail.value in rails]
    pooled = {b.rail.value: b for b in counted if b.miner_hotkey is None}
    attributed = {(b.miner_hotkey, b.rail.value): b for b in counted if b.miner_hotkey is not None}

    leaves, leaf_notes = good_period_leaves(periods)
    notes.extend(leaf_notes)
    tally = _tally(leaves, devices, uids, dw, rails)
    notes.extend(tally.notes)

    attributed_rails = {rail for _, rail in attributed}
    pooled_scales = _pooled_scales(tally, claimed_revenue(periods, rails), pooled, economics,
                                   [r for r in rails if r not in attributed_rails])
    hotkeys = {uid: hotkey for hotkey, uid in uids.items()}
    hotkeys.update({dev.uid: dev.miner_hotkey for dev in devices.values()})
    scales = _miner_scales(tally, hotkeys, pooled_scales, attributed, economics)
    caps_uusd = _caps_uusd(tally, scales, economics)
    debt_pay = _debt_pay_uusd(tally, economics)
    if tao_usd_uusd:
        caps_rao = {uid: cap * RAO_PER_TAO / tao_usd_uusd for uid, cap in caps_uusd.items()}
        debts_rao = {uid: pay * RAO_PER_TAO / tao_usd_uusd for uid, pay in debt_pay.items()}
    else:
        notes.append("no TAO/USD price: usage caps and debts are zero")
        caps_rao = {uid: ZERO for uid in caps_uusd}
        debts_rao = {}

    if gateway_fraud:
        notes.append("gateway fraud proven: usage pool is zero and refunds charge nobody for the window")
        pool = ZERO
        debts_rao = {}
    else:
        pool = usage_pool(sum(b.rao for b in counted), emission_rao, to_fraction(economics.u_max))

    alloc = water_fill(pool, tally.scores, caps_rao)
    amounts: dict[int, int] = defaultdict(int)
    debts: dict[int, int] = defaultdict(int)
    for (uid, _), amount in tally.amounts.items():
        amounts[uid] += amount
    for (uid, _), debt in tally.debts.items():
        debts[uid] += debt
    logger.debug("usage pool %s rao, allocated %s rao", pool, sum(alloc.values(), ZERO))
    return UsageResult(
        pool_rao=pool,
        scores=tally.scores,
        caps_rao=caps_rao,
        alloc_rao={uid: a for uid, a in sorted(alloc.items())},
        amounts_uusd=dict(sorted(amounts.items())),
        rail_scales=pooled_scales,
        miner_scales=scales,
        debts_uusd=dict(sorted(debts.items())),
        debts_rao={uid: d for uid, d in debts_rao.items() if d > 0},
        notes=tuple(notes),
    )
