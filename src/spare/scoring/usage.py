"""Usage pay: score, per-miner caps, the usage pool and water-filling (docs/ARCHITECTURE.md §10.3-6).

* Score ``S_m = Σ amount × dw(class)`` over leaves of GOOD periods for eligible, ungated devices.
* Per-rail scale ``s_rail = min(1, verified_burn_rail / (β_rail × claimed_rail))``.
* Cap ``C_m = Σ_rail κ_rail × β_rail × s_rail × amount_m,rail`` (micro-USD, converted to rao at TAO/USD).
* Pool ``U = min(Σ verified burn in rao, u_max × E)``.
* ``U`` is water-filled by ``S`` under the caps. What no cap can absorb stays unallocated: usage is never
  normalized up.

Why a coalition cannot profit: ``claimed_rail`` is never below the amounts the scorer pays on, so
``β × s_rail × amount_m ≤ verified_burn_rail × amount_m / claimed_rail``. Summed over any set of miners
that is at most ``verified_burn_rail``, so their usage reward is at most ``κ × burn < burn`` in USD terms.
Demand weights only move pay *within* those caps.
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
from ..protocol.ledger import LedgerLeaf, Rail, leaf_sort_key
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
    """Usage pay for the window. Every mapping is keyed by uid (or rail name) and sorted."""

    pool_rao: Fraction
    scores: Mapping[int, Fraction]
    caps_rao: Mapping[int, Fraction]
    alloc_rao: Mapping[int, Fraction]
    amounts_uusd: Mapping[int, int]
    rail_scales: Mapping[str, Fraction]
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
    amounts: dict[tuple[int, str], int]  # (uid, rail) → amount clamped at zero
    scores: dict[int, Fraction]
    notes: list[str]


def _tally(
    leaves: Iterable[LedgerLeaf], devices: Mapping[str, UsageDevice], dw: Mapping[str, Fraction],
    rails: tuple[str, ...],
) -> _Tally:
    net: dict[tuple[int, str], int] = defaultdict(int)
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
        net[(dev.uid, rail)] += leaf.amount_uusd
        weighted[dev.uid] += leaf.amount_uusd * weight_of(dev.demand_class, dw)
    notes.extend(f"leaves on rail {rail} not counted" for rail in sorted(ignored_rails))
    return _Tally(
        amounts={key: max(0, amount) for key, amount in sorted(net.items())},
        scores={uid: max(ZERO, score) for uid, score in sorted(weighted.items())},
        notes=notes,
    )


def _rail_scales(
    tally: _Tally, claimed_header: Mapping[str, int], burns: Mapping[str, RailBurn], economics: Economics,
    rails: tuple[str, ...],
) -> dict[str, Fraction]:
    scales: dict[str, Fraction] = {}
    for rail in rails:
        paid_on = sum(amount for (_, r), amount in tally.amounts.items() if r == rail)
        claimed = max(claimed_header.get(rail, 0), paid_on)
        burn = burns[rail].uusd if rail in burns else 0
        scales[rail] = rail_scale(burn, claimed, to_fraction(economics.rails[rail].beta))
    return scales


def _caps_uusd(tally: _Tally, scales: Mapping[str, Fraction], economics: Economics) -> dict[int, Fraction]:
    caps: dict[int, Fraction] = defaultdict(Fraction)
    for (uid, rail), amount in tally.amounts.items():
        rail_econ = economics.rails[rail]
        caps[uid] += to_fraction(rail_econ.kappa) * to_fraction(rail_econ.beta) * scales[rail] * amount
    return dict(sorted(caps.items()))


def compute_usage(
    *,
    periods: Iterable[PeriodLedger],
    devices: Mapping[str, UsageDevice],
    dw: Mapping[str, Fraction],
    burns: Iterable[RailBurn],
    economics: Economics,
    dev_network: bool,
    emission_rao: int,
    tao_usd_uusd: int | None,
    gateway_fraud: bool,
) -> UsageResult:
    """Usage pay for the window (steps 3-6 of §10).

    ``devices`` maps ``device_pub`` to the devices that may earn usage (eligible and past the gate).
    """
    periods = tuple(periods)
    rails = counted_rails(economics, dev_network)
    burn_by_rail = {b.rail.value: b for b in burns}
    notes: list[str] = [f"burn on rail {r} not counted" for r in sorted(burn_by_rail) if r not in rails]

    leaves, leaf_notes = good_period_leaves(periods)
    notes.extend(leaf_notes)
    tally = _tally(leaves, devices, dw, rails)
    notes.extend(tally.notes)

    scales = _rail_scales(tally, claimed_revenue(periods, rails), burn_by_rail, economics, rails)
    caps_uusd = _caps_uusd(tally, scales, economics)
    if tao_usd_uusd:
        caps_rao = {uid: cap * RAO_PER_TAO / tao_usd_uusd for uid, cap in caps_uusd.items()}
    else:
        notes.append("no TAO/USD price: usage caps are zero")
        caps_rao = {uid: ZERO for uid in caps_uusd}

    if gateway_fraud:
        notes.append("gateway fraud proven: usage pool is zero for the window")
        pool = ZERO
    else:
        burn_rao = sum(burn_by_rail[r].rao for r in rails if r in burn_by_rail)
        pool = usage_pool(burn_rao, emission_rao, to_fraction(economics.u_max))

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
        rail_scales=scales,
        notes=tuple(notes),
    )
