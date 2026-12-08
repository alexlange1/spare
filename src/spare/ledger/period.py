"""Period files: the gateway's signed, hash-chained header plus the period's leaves (D4).

:class:`PeriodBuilder` is used by the gateway's ledger writer; :func:`verify_period_file` by validators
(and by the gateway itself before serving). A file that verifies here is internally sound; whether the
period is paid also depends on its on-chain commitment (:mod:`spare.ledger.commitments`).
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from ..crypto import sr25519
from ..crypto.canonical import CanonicalError, dumps, hash_canonical
from ..crypto.merkle import MerkleError, merkle_root_hex
from ..protocol.ledger import (
    AvailableEntry,
    BuybackRef,
    DemandStat,
    LeafKind,
    LedgerLeaf,
    PeriodFile,
    PeriodHeader,
    Rail,
    available_problems,
    header_sig_preimage,
    leaf_sort_key,
)
from ..protocol.status import PeriodVerdict
from .errors import PeriodBuildError
from .leaves import available_root

logger = logging.getLogger(__name__)


def order_leaves(leaves: Iterable[LedgerLeaf]) -> list[LedgerLeaf]:
    """Leaves in their canonical in-period order (:func:`spare.protocol.ledger.leaf_sort_key`)."""
    return sorted(leaves, key=leaf_sort_key)


def leaves_root(leaves: Iterable[LedgerLeaf]) -> str:
    """RFC 6962 root over ``canonical(leaf)`` in :func:`leaf_sort_key` order."""
    return merkle_root_hex([dumps(leaf) for leaf in order_leaves(leaves)])


def revenue_by_rail(leaves: Iterable[LedgerLeaf]) -> dict[str, int]:
    """Net leaf amounts per rail (lease amounts plus non-positive adjustments)."""
    totals: dict[str, int] = {}
    for leaf in leaves:
        totals[leaf.rail.value] = totals.get(leaf.rail.value, 0) + leaf.amount_uusd
    return totals


def revenue_matches(claimed: Mapping[str, int], leaves: Iterable[LedgerLeaf]) -> bool:
    """True if ``claimed`` equals :func:`revenue_by_rail` over ``leaves``, a missing rail counting as 0."""
    actual = revenue_by_rail(leaves)
    return all(claimed.get(rail, 0) == actual.get(rail, 0) for rail in set(claimed) | set(actual))


def period_bounds(period: int, period_ms: int) -> tuple[int, int]:
    """``(start_ms, end_ms)`` of a ledger period on the gateway clock."""
    return period * period_ms, (period + 1) * period_ms


def _leaf_problems(leaves: Sequence[LedgerLeaf], period: int, period_ms: int) -> list[str]:
    problems: list[str] = []
    seen: set[tuple[str, int, int]] = set()
    for leaf in leaves:
        key = leaf_sort_key(leaf)
        if key in seen:
            problems.append(f"duplicate leaf {key}")
        seen.add(key)
        if leaf.period != period:
            problems.append(f"leaf {key} belongs to period {leaf.period}")
        if leaf.kind is LeafKind.LEASE and leaf.end_ms // period_ms != leaf.period:
            problems.append(f"lease leaf {key} ends outside its period")
        if leaf.kind is LeafKind.ADJUSTMENT and leaf.ref_period is not None and leaf.ref_period > leaf.period:
            problems.append(f"adjustment {key} corrects a later period")
        if leaf.kind is LeafKind.ADJUSTMENT and leaf.rail is not Rail.CARD:
            problems.append(f"adjustment {key} on rail {leaf.rail.value}: only card payments are refunded")
    return problems


class PeriodBuilder:
    """Builds and signs the gateway's period files for one subnet.

    ``signer`` is the gateway's sr25519 signing keypair (``bittensor.keyfiles.Keypair``).
    """

    def __init__(self, *, netuid: int, period_ms: int, signer: Any) -> None:
        if period_ms <= 0:
            raise PeriodBuildError("period_ms must be > 0")
        self._netuid = netuid
        self._period_ms = period_ms
        self._signer = signer

    @property
    def gateway_key(self) -> str:
        """SS58 of the signing key, as written into every header."""
        return str(self._signer.ss58_address)

    def build(
        self,
        period: int,
        leaves: Iterable[LedgerLeaf],
        prev: str,
        *,
        revenue_uusd: Mapping[Rail, int] | None = None,
        demand: Mapping[str, DemandStat] | None = None,
        demand_window: Mapping[str, DemandStat] | None = None,
        available: Iterable[AvailableEntry] = (),
        up_ms: int = 0,
        buybacks: Iterable[BuybackRef] = (),
        gamma_spent_cum_uusd: int = 0,
        gamma_block: int = 0,
        prev_gamma_revenue_cum_uusd: int = 0,
        commit_block: int | None = None,
    ) -> PeriodFile:
        """Header, hash and signature for ``period``.

        ``prev`` is the previous header's hash (64 zeros for the gateway's first period). ``revenue_uusd``
        defaults to :func:`revenue_by_rail` over ``leaves``; an explicit value must equal it (a missing rail
        counts as 0), since validators reject any other header as ``BAD_HEADER``. ``demand`` holds this
        period's distinct renters per demand class, ``demand_window`` the distinct renters over the demand
        window ending with this period (``Timing.demand_window_periods``). ``up_ms`` is how long the gateway's
        ledger ticker ran in the period and ``available`` the phones' entries (rooted in ``available_root``).
        ``prev_gamma_revenue_cum_uusd`` is the previous header's ``gamma_revenue_cum_uusd`` (0 for the first
        period); this period's gamma revenue is added to it.

        Raises:
            PeriodBuildError: the leaves or the header fields cannot form a valid period file (an adjustment on a rail
                other than card among them, or any integer outside +/-(2**53 - 1), which canonical JSON cannot
                encode).
        """
        ordered = order_leaves(leaves)
        problems = _leaf_problems(ordered, period, self._period_ms)
        if problems:
            raise PeriodBuildError(f"period {period}: " + "; ".join(problems))
        revenue = (
            revenue_by_rail(ordered)
            if revenue_uusd is None
            else {Rail(rail).value: amount for rail, amount in revenue_uusd.items()}
        )
        if not revenue_matches(revenue, ordered):
            raise PeriodBuildError(f"period {period}: revenue_uusd differs from the net leaf amounts per rail")
        entries = list(available)
        problems = available_problems(entries, up_ms)
        if up_ms > self._period_ms:
            problems.append("up_ms exceeds period_ms")
        if problems:
            raise PeriodBuildError(f"period {period}: " + "; ".join(problems))
        start_ms, end_ms = period_bounds(period, self._period_ms)
        try:
            header = PeriodHeader(
                netuid=self._netuid,
                period=period,
                period_ms=self._period_ms,
                start_ms=start_ms,
                end_ms=end_ms,
                leaf_count=len(ordered),
                root=merkle_root_hex([dumps(leaf) for leaf in ordered]),
                prev=prev,
                revenue_uusd=revenue,
                demand=dict(demand or {}),
                demand_window=dict(demand_window or {}),
                up_ms=up_ms,
                available_root=available_root(entries),
                available_count=len(entries),
                buybacks=sorted(buybacks, key=lambda b: (b.block, b.extrinsic_index)),
                gamma_spent_cum_uusd=gamma_spent_cum_uusd,
                gamma_block=gamma_block,
                gamma_revenue_cum_uusd=prev_gamma_revenue_cum_uusd + revenue.get(Rail.GAMMA.value, 0),
                gateway_key=self.gateway_key,
            )
            header_hash = hash_canonical(header)
            sig = sr25519.sign(self._signer, header_sig_preimage(header_hash))
            period_file = PeriodFile(
                header=header, header_hash=header_hash, sig=sig, leaves=ordered, commit_block=commit_block
            )
        except (ValidationError, MerkleError, CanonicalError, sr25519.Sr25519Error) as exc:
            raise PeriodBuildError(f"period {period}: {exc}") from exc
        logger.info(
            "period file built",
            extra={"event": "period_built", "period": period, "leaves": len(ordered), "header_hash": header_hash},
        )
        return period_file


@dataclass(frozen=True)
class PeriodCheck:
    """Details behind a :func:`verify_period_file` verdict.

    ``header_ok`` covers the header's own fields (period, ``period_ms``, netuid, bounds, ``leaf_count``) and
    ``revenue_matches_leaves``; ``leaves_ok``, ``order_ok`` and ``root_ok`` cover the served leaves.
    """

    sig_ok: bool
    hash_ok: bool
    prev_ok: bool
    header_ok: bool
    order_ok: bool
    leaves_ok: bool
    root_ok: bool
    revenue_matches_leaves: bool
    problems: tuple[str, ...]


def _header_problems(header: PeriodHeader, expected_period: int | None, expected_period_ms: int | None,
                     expected_netuid: int | None) -> list[str]:
    """Problems of the header's own fields, independent of the served leaves."""
    problems: list[str] = []
    if expected_period is not None and header.period != expected_period:
        problems.append(f"header is for period {header.period}, not {expected_period}")
    if expected_period_ms is not None and header.period_ms != expected_period_ms:
        problems.append(f"period_ms {header.period_ms} differs from {expected_period_ms}")
    if expected_netuid is not None and header.netuid != expected_netuid:
        problems.append(f"netuid {header.netuid} differs from {expected_netuid}")
    if (header.start_ms, header.end_ms) != period_bounds(header.period, header.period_ms):
        problems.append("start_ms/end_ms do not match period * period_ms")
    if header.up_ms > header.period_ms:
        problems.append("up_ms exceeds period_ms")
    return problems


def _summary_problems(header: PeriodHeader, leaves: Sequence[LedgerLeaf], revenue_ok: bool) -> list[str]:
    """Problems of the header's summary of the leaves (count and revenue)."""
    problems: list[str] = []
    if header.leaf_count != len(leaves):
        problems.append(f"leaf_count {header.leaf_count} but {len(leaves)} leaves served")
    if not revenue_ok:
        problems.append("revenue_uusd differs from the net leaf amounts per rail")
    return problems


def verify_period_file(
    pf: PeriodFile,
    gateway_key_ss58: str,
    expected_prev: str | None = None,
    *,
    expected_period: int | None = None,
    expected_period_ms: int | None = None,
    expected_netuid: int | None = None,
) -> tuple[PeriodVerdict, PeriodCheck]:
    """Check a served period file on its own.

    Verdict precedence:

    1. ``BAD_SIG``: wrong gateway key or signature;
    2. ``HASH_MISMATCH``: ``header_hash`` is not the hash of the header;
    3. ``UNCHAINED``: ``prev`` differs from ``expected_prev``;
    4. ``BAD_HEADER``: a field of the header is wrong on its own (period, ``period_ms`` or netuid other than
       expected, start/end not the period's bounds, ``up_ms`` longer than the period);
    5. ``BAD_LEAF``: the served leaves are not the signed ones (order, leaf validity, root), or one is an adjustment
       on a rail other than card (only card payments are refunded, so gamma revenue is never negative);
    6. ``BAD_HEADER``: the served leaves are the signed ones, but the header summarises them wrongly
       (``leaf_count``, or ``revenue_uusd`` not the net leaf amounts per rail, a missing rail counting as 0);
    7. else ``GOOD``.
    """
    header = pf.header
    problems: list[str] = []

    hash_ok = hash_canonical(header) == pf.header_hash
    if not hash_ok:
        problems.append("header_hash is not SHA256(canonical(header))")
    key_ok = header.gateway_key == gateway_key_ss58
    if not key_ok:
        problems.append("header names a different gateway key")
    sig_ok = key_ok and sr25519.verify(gateway_key_ss58, header_sig_preimage(pf.header_hash), pf.sig)
    if key_ok and not sig_ok:
        problems.append("gateway signature does not verify")
    prev_ok = expected_prev is None or header.prev == expected_prev
    if not prev_ok:
        problems.append("prev does not match the previous header hash")

    header_problems = _header_problems(header, expected_period, expected_period_ms, expected_netuid)
    revenue_ok = revenue_matches(header.revenue_uusd, pf.leaves)
    summary_problems = _summary_problems(header, pf.leaves, revenue_ok)
    order_ok = all(leaf_sort_key(a) < leaf_sort_key(b) for a, b in zip(pf.leaves, pf.leaves[1:], strict=False))
    if not order_ok:
        problems.append("leaves are not strictly ordered by leaf_sort_key")
    leaf_problems = _leaf_problems(pf.leaves, header.period, header.period_ms)
    root_ok = leaves_root(pf.leaves) == header.root
    if not root_ok:
        problems.append("root does not recompute")
    problems.extend(header_problems + leaf_problems + summary_problems)
    leaves_bad = bool(leaf_problems) or not order_ok or not root_ok

    if not sig_ok:
        verdict = PeriodVerdict.BAD_SIG
    elif not hash_ok:
        verdict = PeriodVerdict.HASH_MISMATCH
    elif not prev_ok:
        verdict = PeriodVerdict.UNCHAINED
    elif header_problems:
        verdict = PeriodVerdict.BAD_HEADER
    elif leaves_bad:
        verdict = PeriodVerdict.BAD_LEAF
    elif summary_problems:
        verdict = PeriodVerdict.BAD_HEADER
    else:
        verdict = PeriodVerdict.GOOD
    check = PeriodCheck(
        sig_ok=sig_ok,
        hash_ok=hash_ok,
        prev_ok=prev_ok,
        header_ok=not header_problems and not summary_problems,
        order_ok=order_ok,
        leaves_ok=not leaf_problems,
        root_ok=root_ok,
        revenue_matches_leaves=revenue_ok,
        problems=tuple(problems),
    )
    if verdict is not PeriodVerdict.GOOD:
        logger.warning(
            "period file rejected",
            extra={"event": "period_rejected", "period": header.period, "reason": verdict.value},
        )
    return verdict, check


__all__ = [
    "PeriodBuilder",
    "PeriodCheck",
    "leaves_root",
    "order_leaves",
    "period_bounds",
    "revenue_by_rail",
    "revenue_matches",
    "verify_period_file",
]
