"""Scoring rounds and weight setting (docs/ARCHITECTURE.md §10).

The window is the last ``window_periods`` *settled* ledger periods: period ``P`` is settled once the chain's
finalized head is past ``(P + 1 + settlement_periods) × period``. Every chain read is pinned to the window-end
block, the last block whose timestamp is at most the end of the window's last period plus settlement, so honest
validators read identical state. :class:`WeightRunner` assembles :class:`~spare.scoring.ScoringInputs` from the
store's tables only (never from in-memory counters), calls :func:`spare.scoring.score`, and every
``weights_interval_blocks`` sets the weights on chain with the configured ``version_key``. Each attempt is
persisted, and the last status document is kept for ``GET /v1/status``.

Factory fan-out (shadow only): a factory (keybox) batch key behind more than ``ValidatorConfig.factory_fanout_max``
phones of one hotkey, or under several hotkeys, gives its phones the shadow reason ``factory_fanout`` (a leaked
keybox mints any number of phones); the status document lists the batch keys with their counts.

Burns: card burns are attributed to miners, one :class:`~spare.scoring.RailBurn` per hotkey that the window's
``AddStakeBurn`` s by the published buyback coldkey name. Gamma is pooled: every gamma unit a renter spent at the
gateway's service hotkey was burned when it was minted, so the window's gamma revenue counts as burned at β, provided
the gateway's cumulative gamma claims hold (:func:`check_gamma_claims`): from the period before the window to its end
the headers form one hash chain whose ``gamma_revenue_cum_uusd`` only grows by each period's gamma revenue (never
negative, restarted only at the gateway's first ledger period) and never exceeds the gamma the linked renters spent
(``gamma_spent_cum_uusd``), which never exceeds what the chain shows spent at the service at the window-end block. A
broken claim is gateway fraud for the window; a missing file leaves the gamma claims unchecked and unpaid. The gamma
burn never exceeds what the count grew by over the window.

Refunds: an adjustment leaf counts only if it checks out against the card lease index
(:mod:`spare.validator.adjustments`); the others are left out of the window's leaves and counted by reason in the
status document.

Realized emission ``E`` integrates emission snapshots at fixed blocks only, the window's start and end blocks and the
stride blocks between them, so it is a function of finalized chain state and every validator computes the same.
"""

from __future__ import annotations

import logging
import math
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from fractions import Fraction

from ..chain.adapter import ChainAdapter, ChainError, MetagraphView, StateUnavailable
from ..chain.keys import KeyBundle
from ..config import Settings
from ..crypto.canonical import hash_canonical
from ..obs import METRICS
from ..protocol.common import RAO_PER_TAO, ZERO_HASH
from ..protocol.ledger import DemandStat, LeafKind, PeriodFile, PeriodHeader, Rail
from ..protocol.status import FactoryBatch, PeriodVerdict, ProbeOutcome, RejectReason, ValidatorStatus
from ..scoring import (
    DeviceRecord,
    HiddenJobResult,
    KidBinding,
    PeriodLedger,
    ProbeResult,
    RailBurn,
    ScoringInputs,
    ScoringResult,
    score,
    to_fraction,
    window_demand,
)
from .adjustments import IgnoredAdjustment, card_floor, check_adjustments, lease_row
from .chainwatch import block_timestamp, emission_stride, last_block_at_or_before, store_snapshot
from .devicesets import DeviceSetResolver
from .store import (
    META_FIRST_LEDGER_PERIOD,
    META_FIRST_VERIFIED_PERIOD,
    META_LAST_STATUS,
    JobOutcome,
    SnapshotRow,
    ValidatorStore,
    VerdictRow,
)

logger = logging.getLogger(__name__)

RELIABILITY_LOOKBACK_WINDOWS = 7  # hidden jobs from the last 7 windows count for reliability
DEVICE_HISTORY_PERIODS = 64  # attestation periods of verdict history read for keeper runs
GAMMA_UNITS_PER_UUSD = 1_000  # 10^9 gamma units per USD
UNVERIFIED_ID_PREFIX = "unverified:"
MAX_STATUS_BATCHES = 100  # factory batch keys listed in the status document
WEIGHT_SETS = METRICS.counter("spare_validator_weight_sets_total", "Weight-setting attempts by result.", ("result",))
U_EFF = METRICS.gauge("spare_validator_u_eff", "Share of miner emission paid as usage in the last scoring round.")
GAMMA_CLAIMS = METRICS.counter("spare_validator_gamma_claims_total", "Scoring rounds by gamma claim check.",
                               ("result",))


@dataclass(frozen=True)
class ScoringWindow:
    """The settled ledger periods ``[first_period, last_period]`` and the blocks the reads are pinned to."""

    first_period: int
    last_period: int
    start_block: int
    end_block: int
    start_ms: int
    end_ms: int
    current_attest_period: int


@dataclass(frozen=True)
class GammaCheck:
    """Outcome of :func:`check_gamma_claims`: ``problems`` prove gateway fraud; ``complete`` is False when a missing
    period file left a link of the cumulative gamma revenue unchecked."""

    problems: tuple[str, ...]
    complete: bool


def check_gamma_claims(headers: Mapping[int, PeriodHeader | None], spent_uusd: int | None, *,
                       first_ledger_period: int | None, high_water: tuple[int, int] | None = None) -> GammaCheck:
    """Check the gateway's cumulative gamma claims over ``headers``: the verified headers of the period before the
    window up to the window's last period, by period (None where no verified file exists).

    The headers must be one hash chain carrying one count (lead decision M): gamma revenue is never negative (gamma
    has no refunds, so a lower count could claim the same spend again); each header's ``prev`` is the hash of the one
    before it, its ``gamma_revenue_cum_uusd`` that one's plus its own ``revenue_uusd["gamma"]`` and its
    ``gamma_spent_cum_uusd`` never below that one's. ``prev`` = zeros starts the count (the cumulative revenue is then
    its own) only at the gateway's first ledger period ``first_ledger_period``, with no header before it; anywhere
    else the count restarted, so a gateway ledger reset is gamma fraud for every window that holds it. Every header's
    cumulative revenue stays within its own ``gamma_spent_cum_uusd``, and the last one's spend within ``spent_uusd``,
    the gamma the chain shows spent at the service hotkey (None: not read, because the header claims no spend). The
    count never falls below ``high_water``, the highest count this validator verified, at its period: a count that
    restarted before the window would otherwise claim the spend counted before the restart again. A missing header
    leaves its links unchecked (``complete`` False), unless its period is before the gateway's first ledger period.
    """
    problems: list[str] = []
    for header in headers.values():
        if header is None:
            continue
        if _gamma(header) < 0:
            problems.append(f"period {header.period}: negative gamma revenue")
        if header.prev == ZERO_HASH and (header.period != first_ledger_period
                                         or headers.get(header.period - 1) is not None):
            problems.append(f"period {header.period}: the gamma count restarts after the gateway's first period")
        elif header.prev == ZERO_HASH and header.gamma_revenue_cum_uusd != _gamma(header):
            problems.append(f"period {header.period}: the first cumulative gamma revenue is not its own")
        if header.gamma_revenue_cum_uusd > header.gamma_spent_cum_uusd:
            problems.append(f"period {header.period}: more gamma revenue claimed than the linked renters spent")
        if high_water is not None and header.period > high_water[0] and header.gamma_revenue_cum_uusd < high_water[1]:
            problems.append(f"period {header.period}: the gamma count is below the count of period {high_water[0]}")
    for period in sorted(headers)[1:]:
        before, after = headers[period - 1], headers[period]
        if before is None or after is None or after.prev == ZERO_HASH:
            continue
        if after.prev != hash_canonical(before):
            problems.append(f"period {period}: the header does not chain to period {period - 1}")
        elif after.gamma_revenue_cum_uusd != before.gamma_revenue_cum_uusd + _gamma(after):
            problems.append(f"period {period}: cumulative gamma revenue does not follow period {period - 1}")
        if after.gamma_spent_cum_uusd < before.gamma_spent_cum_uusd:
            problems.append(f"period {period}: the gamma spent went down")
    last = next((headers[p] for p in sorted(headers, reverse=True) if headers[p] is not None), None)
    if last is not None and spent_uusd is not None and last.gamma_spent_cum_uusd > spent_uusd:
        problems.append(f"period {last.period}: more gamma spent claimed than the chain shows at the service")
    complete = all(header is not None or (first_ledger_period is not None and period < first_ledger_period)
                   for period, header in headers.items())
    return GammaCheck(tuple(problems), complete)


def _gamma(header: PeriodHeader) -> int:
    return header.revenue_uusd.get(Rail.GAMMA.value, 0)


@dataclass(frozen=True)
class Round:
    """One scoring round: its window, inputs and result."""

    window: ScoringWindow
    inputs: ScoringInputs
    result: ScoringResult
    buybacks_rao: int
    factory_batches: tuple[FactoryBatch, ...] = ()
    ignored_adjustments: dict[str, int] = field(default_factory=dict)  # by reason (adjustments.IgnoredAdjustment)


def version_string(version_key: int) -> str:
    """``major*10000 + minor*100 + patch`` as ``major.minor.patch``."""
    return f"{version_key // 10000}.{version_key // 100 % 100}.{version_key % 100}"


def realized_emission_rao(snapshots: Sequence[SnapshotRow], start_block: int, end_block: int) -> int:
    """TAO value of miner emission over ``[start_block, end_block)``, integrated piecewise over the snapshots
    (each snapshot holds until the next one): ``Σ Δblocks × alpha_per_tempo / tempo × moving_price``.

    Without a snapshot at or before ``start_block`` (state unreadable there, e.g. before the subnet existed) the
    earliest snapshot is taken to hold from ``start_block`` on."""
    points = sorted((s for s in snapshots if s.block <= end_block), key=lambda s: s.block)
    before = [s for s in points if s.block <= start_block]
    points = before[-1:] + [s for s in points if s.block > start_block]
    total = Fraction(0)
    for i, snap in enumerate(points):
        seg_start = start_block if i == 0 else max(snap.block, start_block)
        seg_end = min(points[i + 1].block if i + 1 < len(points) else end_block, end_block)
        if seg_end > seg_start and snap.tempo > 0:
            total += Fraction((seg_end - seg_start) * snap.miner_alpha_rao_per_tempo * snap.moving_price_rao,
                              snap.tempo * RAO_PER_TAO)
    return math.floor(total)


def factory_batches(rows: Sequence[VerdictRow], max_per_hotkey: int) -> tuple[FactoryBatch, ...]:
    """The factory batch keys behind the ``ok`` verdicts in ``rows``, with the phones and hotkeys each one backs.
    A batch key behind more than ``max_per_hotkey`` ``device_id`` s of one hotkey, or under several hotkeys, is
    flagged. Flagged first, then by phone count."""
    ids: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))  # batch -> hotkey -> device_ids
    for row in rows:
        if row.ok and row.device_id is not None:
            for batch in row.factory_batches:
                ids[batch][row.miner_hotkey].add(row.device_id)
    batches = [FactoryBatch(batch=batch, device_ids=len(set().union(*by_hotkey.values())), hotkeys=len(by_hotkey),
                            flagged=len(by_hotkey) > 1 or max(map(len, by_hotkey.values())) > max_per_hotkey)
               for batch, by_hotkey in ids.items()]
    batches.sort(key=lambda b: (not b.flagged, -b.device_ids, b.batch))
    return tuple(batches)


def device_records(rows: Sequence[VerdictRow], metagraph: MetagraphView, current_attest_period: int, *,
                   flagged_batches: frozenset[str] = frozenset()) -> tuple[DeviceRecord, ...]:
    """One :class:`DeviceRecord` per recently seen ``device_pub`` from its verdict history.

    The hotkey is the one with the newest ``ok`` verdict (a ``K_id`` is bound to one hotkey by its enrollment
    challenge). Standing reasons: ``REVOKED`` once a verified certificate shows up on the status list, and the
    reasons of a rejected bundle newer than the newest ``ok`` one. A device whose newest ``ok`` bundle hangs off
    one of ``flagged_batches`` gets the shadow reason ``FACTORY_FANOUT``. Devices never verified are reported with
    a placeholder ``device_id`` (they are never eligible). Devices whose hotkey holds no UID are left out.
    """
    by_pub: dict[str, list[VerdictRow]] = defaultdict(list)
    for row in rows:
        if row.attest_period <= current_attest_period:
            by_pub[row.device_pub].append(row)
    records = []
    for device_pub, history in sorted(by_pub.items()):
        if max(r.attest_period for r in history) < current_attest_period - 1:
            continue
        record = _device_record(device_pub, history, metagraph, flagged_batches)
        if record is not None:
            records.append(record)
    return tuple(records)


def _device_record(device_pub: str, history: list[VerdictRow], metagraph: MetagraphView,
                   flagged_batches: frozenset[str]) -> DeviceRecord | None:
    ok_rows = [r for r in history if r.ok and r.device_id is not None]
    if ok_rows:
        newest_ok = max(ok_rows, key=lambda r: r.attest_period)
        hotkey = newest_ok.miner_hotkey
        mine = [r for r in history if r.miner_hotkey == hotkey]
        reasons: set[RejectReason] = set()
        if any(r.revoked for r in mine if r.ok):
            reasons.add(RejectReason.REVOKED)
        for r in mine:
            if not r.ok and r.attest_period > newest_ok.attest_period:
                reasons.update(_reasons(r.reasons))
        device_id = newest_ok.device_id or ""
        verified = frozenset(r.attest_period for r in mine if r.ok and not r.revoked)
        demand_class = newest_ok.model_slug or "unknown"
        shadow = {reason for r in mine for reason in _reasons(r.shadow_reasons)}
        if flagged_batches.intersection(newest_ok.factory_batches):
            shadow.add(RejectReason.FACTORY_FANOUT)
    else:
        newest = max(history, key=lambda r: (r.attest_period, r.miner_hotkey))
        hotkey, device_id, verified = newest.miner_hotkey, UNVERIFIED_ID_PREFIX + device_pub, frozenset()
        reasons = set(_reasons(newest.reasons)) or {RejectReason.BAD_CHAIN}
        demand_class = newest.model_slug or "unknown"
        shadow = set(_reasons(newest.shadow_reasons))
    uid = metagraph.uid_of(hotkey)
    if uid is None:
        return None
    return DeviceRecord(device_pub=device_pub, device_id=device_id, miner_hotkey=hotkey, uid=uid,
                        demand_class=demand_class, verified_attest_periods=verified,
                        reasons=tuple(sorted(reasons, key=lambda r: r.value)),
                        shadow_reasons=tuple(sorted(shadow, key=lambda r: r.value)))


def _reasons(values: Sequence[str]) -> list[RejectReason]:
    out = []
    for value in values:
        try:
            out.append(RejectReason(value))
        except ValueError:
            logger.warning("unknown stored reject reason %r", value)
    return out


class WeightRunner:
    """Builds scoring windows from the store, scores them and sets weights."""

    def __init__(self, store: ValidatorStore, chain: ChainAdapter, devicesets: DeviceSetResolver, *,
                 settings: Settings, signer: KeyBundle, buyback_coldkey: Callable[[], str | None],
                 gateway_reachable: Callable[[], bool] = lambda: False,
                 head: Callable[[], int | None] = lambda: None) -> None:
        """``head`` gives the newest block the chain scan saw (the status document's ``block``; None: the cursor)."""
        self._store = store
        self._chain = chain
        self._devicesets = devicesets
        self._settings = settings
        self._timing = settings.timing
        self._signer = signer
        self._buyback_coldkey = buyback_coldkey
        self._gateway_reachable = gateway_reachable
        self._head = head
        self.last_round: Round | None = None

    # ------------------------------------------------------------------ window

    async def window(self) -> ScoringWindow | None:
        """The current scoring window, or None before the first period has settled."""
        head = await self._chain.finalized_block()
        head_ts = await block_timestamp(self._chain, self._store, head)
        period_ms = self._timing.ledger_period_ms
        last = head_ts // period_ms - 1 - self._timing.settlement_periods
        if last < 0:
            return None
        first = max(0, last - self._timing.window_periods + 1)
        end_ms = (last + 1 + self._timing.settlement_periods) * period_ms
        end_block = await last_block_at_or_before(self._chain, self._store, end_ms, head)
        if end_block is None:
            return None
        start_ms = first * period_ms
        start_block = await last_block_at_or_before(self._chain, self._store, start_ms, end_block) or 0
        return ScoringWindow(first_period=first, last_period=last, start_block=start_block, end_block=end_block,
                             start_ms=start_ms, end_ms=end_ms,
                             current_attest_period=end_block // self._timing.attest_period_blocks)

    # ------------------------------------------------------------------ inputs

    async def build_inputs(self, window: ScoringWindow
                           ) -> tuple[ScoringInputs, int, tuple[FactoryBatch, ...], dict[str, int]]:
        """Scoring inputs for ``window`` from the store and pinned chain reads; also the counted buyback rao, the
        factory batch keys behind the window's devices and the adjustments left out, by reason."""
        metagraph = await self._chain.metagraph(self._settings.netuid, window.end_block)
        rows = await self._store.verdicts(min_period=max(0, window.current_attest_period - DEVICE_HISTORY_PERIODS),
                                          max_period=window.current_attest_period)
        batches = factory_batches(rows, self._settings.validator.factory_fanout_max)
        devices = device_records(rows, metagraph, window.current_attest_period,
                                 flagged_batches=frozenset(b.batch for b in batches if b.flagged))
        periods, headers, ignored = await self._periods(window)
        snapshots = await self._snapshots(window)
        tao_usd = snapshots[-1].tao_usd_uusd if snapshots and snapshots[-1].block == window.end_block else None
        burns, buyback_rao, gamma_fraud = await self._burns(window, periods, tao_usd,
                                                            self._settings.service_hotkey or metagraph.owner_hotkey)
        inputs = ScoringInputs(
            economics=self._settings.economics, dev_network=self._settings.is_dev_network,
            current_attest_period=window.current_attest_period,
            miner_emission_rao=realized_emission_rao(snapshots, window.start_block, window.end_block),
            tao_usd_uusd=tao_usd, devices=devices,
            device_set_commits=await self._devicesets.commits(up_to_block=window.end_block),
            kid_bindings=tuple(KidBinding(p, i) for p, i in await self._store.kid_bindings()),
            hidden_jobs=await self._hidden_jobs(window), probes=await self._probes(window), periods=periods,
            burns=burns, demand=self._demand(headers, periods), owner_hotkey=metagraph.owner_hotkey,
            gateway_fraud=gamma_fraud or await self._gateway_fraud(window))
        return inputs, buyback_rao, batches, ignored

    async def _snapshots(self, window: ScoringWindow) -> list[SnapshotRow]:
        """The emission snapshots at the window's start and end blocks and at every stride block between them (fixed
        blocks, read or reused from the store), never others an earlier round left in the store."""
        stride = emission_stride(self._timing.attest_period_blocks)
        first = -(-(window.start_block + 1) // stride) * stride
        blocks = [window.start_block, *range(first, window.end_block, stride), window.end_block]
        snapshots = []
        for block in blocks:
            try:
                row = await store_snapshot(self._chain, self._store, self._settings.netuid, block)
            except StateUnavailable:
                if block == window.end_block:
                    raise
                # A pruning node (localnet) no longer has that block: the snapshot before it holds on, or the
                # earliest one is extended back to the start (realized_emission_rao). Validators that must agree
                # exactly need an archive endpoint.
                logger.info("emission snapshot at block %d is pruned on this node", block,
                            extra={"event": "snapshot_pruned"})
                continue
            if row is not None:
                snapshots.append(row)
        return snapshots

    async def _periods(self, window: ScoringWindow
                       ) -> tuple[tuple[PeriodLedger, ...], dict[int, PeriodHeader], dict[str, int]]:
        """The window's periods with verdict, leaves, claims and, where the available set verified, ``up_ms`` and
        each phone's entry (a GOOD period whose set is not verified yet adds no time). Adjustments that do not check
        out against the card lease index are left out; their count per reason comes with them."""
        verdicts = await self._store.period_verdicts(window.first_period, window.last_period)
        available = await self._store.verified_available(window.first_period, window.last_period)
        files: dict[int, PeriodFile] = {}
        for period, verdict in verdicts.items():
            stored = await self._store.period_file(period) if verdict == PeriodVerdict.GOOD.value else None
            if stored is not None:
                files[period] = PeriodFile.model_validate_json(stored[1])
        ignored = await self._ignored_adjustments(window, files)
        ledgers, headers = [], {}
        for period in range(window.first_period, window.last_period + 1):
            pf = files.get(period)
            if pf is not None:
                headers[period] = pf.header
                entries = available.get(period)
                ledgers.append(PeriodLedger(period, PeriodVerdict.GOOD,
                                            tuple(leaf for leaf in pf.leaves
                                                  if (leaf.lease_id, leaf.adj_seq) not in ignored),
                                            {rail: max(0, amount) for rail, amount in pf.header.revenue_uusd.items()},
                                            up_ms=pf.header.up_ms if entries is not None else 0,
                                            available=entries or ()))
            else:
                verdict = PeriodVerdict(verdicts.get(period, PeriodVerdict.FILE_UNAVAILABLE.value))
                ledgers.append(PeriodLedger(period, verdict if verdict is not PeriodVerdict.GOOD
                                            else PeriodVerdict.FILE_UNAVAILABLE))
        return tuple(ledgers), headers, dict(sorted(Counter(r.value for r in ignored.values()).items()))

    async def _ignored_adjustments(self, window: ScoringWindow, files: dict[int, PeriodFile]
                                   ) -> dict[tuple[str, int], IgnoredAdjustment]:
        """The adjustments of the window's GOOD periods that do not check out against the card lease index."""
        adjustments = [leaf for pf in files.values() for leaf in pf.leaves if leaf.kind is LeafKind.ADJUSTMENT]
        if not adjustments:
            return {}
        lease_ids = {leaf.lease_id for leaf in adjustments}
        leases = await self._store.card_leases(lease_ids)
        for period in sorted(files):  # the window's own card leases, in case their periods are not indexed yet
            for leaf in files[period].leaves:
                if leaf.kind is LeafKind.LEASE and leaf.rail is Rail.CARD and leaf.lease_id in lease_ids:
                    leases.setdefault(leaf.lease_id, lease_row(leaf))
        floor = max(await self._store.meta_int(META_FIRST_VERIFIED_PERIOD) or 0,
                    card_floor(window.last_period, self._timing.ledger_period_ms))
        ignored = check_adjustments(adjustments, leases, await self._store.card_adjustments(lease_ids), floor=floor)
        if ignored:
            logger.warning("%d adjustment leaves do not check out against the card leases and are not counted",
                           len(ignored), extra={"event": "adjustments_ignored", "period": window.last_period,
                                                "reason": ",".join(sorted({r.value for r in ignored.values()}))})
        return ignored

    def _demand(self, headers: dict[int, PeriodHeader], periods: tuple[PeriodLedger, ...]
                ) -> dict[str, tuple[DemandStat, ...]]:
        good = [headers[p.period] for p in periods if p.verdict is PeriodVerdict.GOOD and p.period in headers]
        return window_demand(good[-self._timing.demand_window_periods:])

    async def _burns(self, window: ScoringWindow, periods: tuple[PeriodLedger, ...], tao_usd: int | None,
                     service_hotkey: str) -> tuple[tuple[RailBurn, ...], int, bool]:
        """The window's verified burns (card per miner hotkey, gamma and fake pooled), the counted buyback rao and
        whether the gateway's gamma claims prove fraud (see the module docstring)."""
        buyback = self._buyback_coldkey()
        card: dict[str, int] = defaultdict(int)
        for event in await self._store.buybacks(window.start_block, window.end_block):
            if event.kind == "stake_burn" and buyback and event.signer_coldkey == buyback:
                card[event.hotkey] += event.amount_rao
        burns = [RailBurn(Rail.CARD, rao, _uusd(rao, tao_usd), miner_hotkey=hotkey)
                 for hotkey, rao in sorted(card.items())]
        gamma, fraud = await self._gamma_burn(window, periods, tao_usd, service_hotkey)
        for burn in (gamma, self._fake_burn(periods, tao_usd)):
            if burn is not None:
                burns.append(burn)
        return tuple(burns), sum(card.values()) + (gamma.rao if gamma is not None else 0), fraud

    async def _gamma_burn(self, window: ScoringWindow, periods: tuple[PeriodLedger, ...], tao_usd: int | None,
                          service_hotkey: str) -> tuple[RailBurn | None, bool]:
        """The window's gamma revenue as burned at β if the gateway's cumulative gamma claims hold; True with it if
        they prove fraud."""
        headers = {p: await self._verified_header(p) for p in range(window.first_period - 1, window.last_period + 1)}
        last = next((headers[p] for p in sorted(headers, reverse=True) if headers[p] is not None), None)
        spent = None
        if last is not None and last.gamma_spent_cum_uusd > 0:
            spends = await self._chain.gamma_spends(self._settings.netuid, service_hotkey, window.end_block)
            spent = sum(spends.values()) // GAMMA_UNITS_PER_UUSD
        check = check_gamma_claims(headers, spent,
                                   first_ledger_period=await self._store.meta_int(META_FIRST_LEDGER_PERIOD),
                                   high_water=await self._store.gamma_high_water())
        if check.problems:
            GAMMA_CLAIMS.inc(result="fraud")
            logger.warning("gateway gamma claims do not hold: %s", "; ".join(check.problems)[:300],
                           extra={"event": "gamma_claims_fraud", "period": window.last_period})
            return None, True
        claimed = sum(_gamma(header) for p in periods
                      if p.verdict is PeriodVerdict.GOOD and (header := headers.get(p.period)) is not None)
        if not check.complete:
            GAMMA_CLAIMS.inc(result="unchecked")
            if claimed:
                logger.info("a period file is missing: the window's gamma revenue is not paid",
                            extra={"event": "gamma_claims_unchecked", "period": window.last_period})
            return None, False
        GAMMA_CLAIMS.inc(result="ok")
        if last is not None:  # never more than the count grew over the window
            before = headers[window.first_period - 1]
            claimed = min(claimed, last.gamma_revenue_cum_uusd - (before.gamma_revenue_cum_uusd if before else 0))
        if claimed <= 0:
            return None, False
        uusd = math.ceil(to_fraction(self._settings.economics.rails[Rail.GAMMA.value].beta) * claimed)
        return RailBurn(Rail.GAMMA, uusd * RAO_PER_TAO // tao_usd if tao_usd else 0, uusd), False

    async def _verified_header(self, period: int) -> PeriodHeader | None:
        """The header of ``period``'s verified period file (whatever its commitment verdict), or None."""
        if period < 0:
            return None
        stored = await self._store.period_file(period)
        if stored is None or stored[2] != PeriodVerdict.GOOD.value:
            return None
        return PeriodFile.model_validate_json(stored[1]).header

    def _fake_burn(self, periods: tuple[PeriodLedger, ...], tao_usd: int | None) -> RailBurn | None:
        """Dev networks only: fake credit has no on-chain burn, so it counts as burned at β (``s_fake = 1``)."""
        if not self._settings.is_dev_network or Rail.FAKE.value not in self._settings.economics.rails:
            return None
        claimed = sum(p.revenue_uusd.get(Rail.FAKE.value, 0) for p in periods if p.verdict is PeriodVerdict.GOOD)
        if claimed <= 0:
            return None
        beta = to_fraction(self._settings.economics.rails[Rail.FAKE.value].beta)
        uusd = math.ceil(beta * claimed)
        rao = uusd * RAO_PER_TAO // tao_usd if tao_usd else 0
        return RailBurn(Rail.FAKE, rao, uusd)

    async def _hidden_jobs(self, window: ScoringWindow) -> tuple[HiddenJobResult, ...]:
        span = max(1, window.end_ms - window.start_ms) * RELIABILITY_LOOKBACK_WINDOWS
        rows = await self._store.hidden_jobs(ended_from_ms=window.end_ms - span, ended_to_ms=window.end_ms)
        return tuple(HiddenJobResult(r.lease_id, r.device_id, r.outcome is JobOutcome.PASSED) for r in rows
                     if r.outcome is not JobOutcome.ABORTED and r.device_id)

    async def _probes(self, window: ScoringWindow) -> tuple[ProbeResult, ...]:
        return tuple(ProbeResult(p.nonce, p.device_pub, ProbeOutcome(p.outcome), p.period)
                     for p in await self._store.probes(window.first_period, window.last_period))

    async def _gateway_fraud(self, window: ScoringWindow) -> bool:
        return any(period is not None and window.first_period <= period <= window.last_period
                   for _, _, period, _ in await self._store.fraud_evidence())

    # ------------------------------------------------------------------ rounds

    async def score_round(self) -> Round | None:
        """Score the current window (None before any period settled)."""
        window = await self.window()
        if window is None:
            return None
        inputs, buyback_rao, batches, ignored = await self.build_inputs(window)
        result = score(inputs)
        self.last_round = Round(window, inputs, result, buyback_rao, batches, ignored)
        U_EFF.set(float(result.u_eff))
        await self._store.set_meta(META_LAST_STATUS, (await self.status()).model_dump_json())
        return self.last_round

    async def maybe_set_weights(self) -> bool:
        """Score and set weights if ``weights_interval_blocks`` passed since this hotkey's last update.
        Returns True if weights were set."""
        head = await self._chain.current_block()
        metagraph = await self._chain.metagraph(self._settings.netuid)
        me = metagraph.by_hotkey(self._signer.hotkey_ss58)
        if me is None:
            logger.error("validator hotkey is not registered on the subnet", extra={"event": "not_registered"})
            return False
        if me.last_update and head - me.last_update < self._timing.weights_interval_blocks:
            return False
        last = await self._store.last_successful_weight_block()
        if last is not None and head - last < self._timing.weights_interval_blocks:
            return False
        current = await self.score_round()
        if current is None or current.result.weights is None:
            logger.info("no weights to set", extra={"event": "weights_skipped"})
            return False
        return await self._submit(current)

    async def _submit(self, current: Round) -> bool:
        weights = dict(current.result.weights or {})
        window = current.window
        try:
            tx = await self._chain.set_weights(self._settings.netuid, weights, self._signer,
                                               version_key=self._settings.validator.version_key)
        except ChainError as exc:
            WEIGHT_SETS.inc(result="unavailable")
            logger.warning("set_weights failed: %s", exc, extra={"event": "weights_failed"})
            return False
        await self._store.put_weight_set(end_block=window.end_block, window=(window.first_period, window.last_period),
                                         weights=weights, success=tx.success, message=tx.message,
                                         tx_block=tx.block if tx.success else None, now_ms=int(time.time() * 1000))
        WEIGHT_SETS.inc(result="ok" if tx.success else tx.message or "failed")
        log = logger.info if tx.success else logger.warning
        log("weights %s for periods %d..%d (%d uids)", "set" if tx.success else f"refused: {tx.message}",
            window.first_period, window.last_period, len(weights),
            extra={"event": "weights_set" if tx.success else "weights_refused", "period": window.last_period})
        return tx.success

    # ------------------------------------------------------------------ status

    async def status(self) -> ValidatorStatus:
        """The public status document from the last round, the chain cursor and the newest block the scan saw (no
        chain read: the endpoint is public)."""
        current = self.last_round
        cursor = await self._store.chain_cursor() or 0
        block = self._head() or cursor
        last_weights = await self._store.last_successful_weight_block()
        verdicts: dict[int, PeriodVerdict] = {}
        miners, u_eff, emission, buybacks, fraud = [], 0.0, 0, 0, False
        if current is not None:
            for p in current.inputs.periods:
                verdicts[p.period] = p.verdict
            miners = current.result.miner_scores()
            u_eff = min(1.0, max(0.0, float(current.result.u_eff)))
            emission, buybacks, fraud = current.inputs.miner_emission_rao, current.buybacks_rao, \
                current.inputs.gateway_fraud
        return ValidatorStatus(
            generated_ms=int(time.time() * 1000), version=version_string(self._settings.validator.version_key),
            profile=self._settings.profile.value, validator_hotkey=self._signer.hotkey_ss58,
            netuid=self._settings.netuid, block=block, chain_cursor=cursor, last_weights_block=last_weights,
            last_scored_period=current.window.last_period if current else None,
            window_start_period=current.window.first_period if current else None,
            window_end_period=current.window.last_period if current else None,
            gateway_reachable=self._gateway_reachable(), gateway_fraud=fraud, periods=verdicts,
            buybacks_rao=buybacks, emission_rao=emission, u_eff=u_eff, miners=miners,
            factory_batches=list(current.factory_batches[:MAX_STATUS_BATCHES]) if current is not None else [],
            ignored_adjustments=dict(current.ignored_adjustments) if current is not None else {})


def _uusd(rao: int, tao_usd: int | None) -> int:
    return rao * tao_usd // RAO_PER_TAO if tao_usd else 0
