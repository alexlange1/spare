"""Checks of the gateway's usage ledger (D4, D7): period files, commitments, receipts, allocation, own leases.

Each round of :meth:`LedgerChecker.check_once`:

1. reads ``GET /v1/trust`` and accepts its gateway key only if the subnet owner coldkey (from the metagraph)
   signed the trust message (and, when configured, it names ``Settings.gateway_key``);
2. polls ``GET /v1/ledger/head`` and fetches every period file not seen yet; each is checked with
   :func:`spare.ledger.period.verify_period_file`, stored, and its available set (each phone's admitted time and
   lease ends) is fetched and checked against the header's ``available_root``, ``available_count`` and ``up_ms``;
   a second, differently signed file for a period is fork evidence;
3. audits sampled leaves (all of them on dev networks): phone receipts with
   :func:`spare.ledger.receipts.verify_receipts`, and the published allocation rule on ``filter`` leaves from
   ``GET .../candidates``; lease overlaps of one phone are checked over all verified files;
4. rebuilds a :class:`~spare.ledger.commitments.CommitmentTracker` from the stored owner commitments (with
   their block timestamps) and the stored verified headers, and persists every period's verdict;
5. indexes the card lease leaves and card adjustments of every new GOOD period (refunds are checked against them,
   :mod:`spare.validator.adjustments`);
6. compares every hidden-job lease's own ``LeaseClosed.leaf`` byte for byte (canonical JSON) with the published
   leaf and verifies its own receipts against it.

Any proven mismatch (fork, failed audit, own-leaf mismatch) is stored as gateway-fraud evidence; the scorer
then pays no usage for windows that contain it.

The sample is ranked by an HMAC under a secret only this validator knows (kept in its store), so the gateway, which
must publish and commit a period before it sees any audit, cannot keep a leaf out of the samples by choosing lease
ids. An audit the gateway does not answer (anything but 404, while it serves the ledger head) is noted as withheld:
once its period has settled it is ``file_unavailable`` (no usage) until the gateway answers, and an audit still
withheld a full window after it was first asked is gateway-fraud evidence.

A period whose commitment may lie in blocks the chain scan could not read (``scan_gaps``) is ``unknown`` instead of
``missing_commit``, ``late_commit`` or ``unchained``: the validator does not know, so it blames nobody (the period
pays nothing either way) and judges it again once the gap is read.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass

from pydantic import ValidationError

from ..chain.adapter import ChainError
from ..crypto.canonical import dumps, hash_canonical
from ..crypto.merkle import MerkleError, sorted_ascii_root
from ..ledger.commitments import CommitmentTracker
from ..ledger.period import verify_period_file
from ..ledger.receipts import find_overlaps, verify_receipts
from ..obs import METRICS
from ..protocol.common import ZERO_HASH
from ..protocol.ledger import (
    AllocMode,
    AvailableEntry,
    LeafKind,
    LedgerLeaf,
    PeriodFile,
    PeriodHeader,
    available_problems,
    card_burn_span,
    card_usage_delay,
    commitment_payload,
)
from ..protocol.renter import LeaseClosed
from ..protocol.status import PeriodVerdict
from .chainwatch import MetagraphCache
from .gateway_client import GatewayClient, GatewayError, GatewayRequestError, TrustDocument
from .store import (
    META_FIRST_LEDGER_PERIOD,
    META_LEDGER_FROM,
    META_SAMPLE_KEY,
    GapRow,
    LeafStatus,
    ValidatorStore,
)

logger = logging.getLogger(__name__)

AUDIT_RECEIPTS = "receipts"
AUDIT_ALLOC = "alloc"
FRAUD_FORK_HEADER = "fork_header"
FRAUD_FORK_COMMIT = "fork_commit"
FRAUD_RECEIPTS = "receipts"
FRAUD_ALLOC = "alloc"
FRAUD_OVERLAP = "overlap"
FRAUD_HIDDEN_LEAF = "hidden_leaf"
FRAUD_WITHHELD = "withheld"
DEFAULT_SAMPLE_SIZE = 8
# Verdicts a commitment the chain scan could not read may explain: such a period is UNKNOWN while a gap covers it.
GAP_VERDICTS = frozenset({PeriodVerdict.MISSING_COMMIT, PeriodVerdict.LATE_COMMIT, PeriodVerdict.UNCHAINED})
FRAUD = METRICS.counter("spare_validator_gateway_fraud_total", "Gateway-fraud evidence found.", ("kind",))
PERIODS = METRICS.counter("spare_validator_period_files_total", "Period files checked by file verdict.", ("verdict",))
WITHHELD = METRICS.counter("spare_validator_withheld_audits_total", "Leaf audits the gateway did not answer.",
                           ("kind",))


def lookback_periods(window_periods: int, settlement_periods: int, buyback_interval_periods: int) -> int:
    """Periods of ledger history scoring reads, counted back from the gateway's head: the window, its settlement and two
    more (the gamma check reads the period before the window), the card periods ``card_usage_delay`` behind the window
    and the ranges of the burns that cover them (``card_burn_span``)."""
    return (window_periods + settlement_periods + 2 + card_usage_delay(buyback_interval_periods, settlement_periods)
            + card_burn_span(buyback_interval_periods, settlement_periods, window_periods))


def kept_periods(window_periods: int, settlement_periods: int, buyback_interval_periods: int) -> int:
    """Periods behind the newest that are still judged again and kept: the history scoring reads plus one more window
    with its settlement, so a verdict can still change while the period is read."""
    return lookback_periods(window_periods, settlement_periods, buyback_interval_periods) + window_periods \
        + settlement_periods + 2


@dataclass(frozen=True)
class LedgerCheckSettings:
    netuid: int
    period_ms: int
    commit_deadline_ms: int
    receipt_interval_ms: int
    tolerance_ms: int
    settlement_periods: int
    window_periods: int
    buyback_interval_periods: int
    dev_network: bool
    sample_size: int = DEFAULT_SAMPLE_SIZE
    expected_gateway_key: str | None = None
    expected_buyback_coldkey: str | None = None

    @property
    def lookback_periods(self) -> int:
        """Periods checked back from the gateway's head on a first start (:func:`lookback_periods`)."""
        return lookback_periods(self.window_periods, self.settlement_periods, self.buyback_interval_periods)

    @property
    def kept_periods(self) -> int:
        """Periods behind the newest stored file that are still judged again (:func:`kept_periods`)."""
        return kept_periods(self.window_periods, self.settlement_periods, self.buyback_interval_periods)

    def settled_ms(self, period: int) -> int:
        """When ``period`` settles (gateway clock): from then on it is in the scoring window."""
        return (period + 1 + self.settlement_periods) * self.period_ms

    def commit_window_ms(self, period: int) -> tuple[int, int]:
        """Chain time in which a commitment covers ``period`` in time: from its end to its deadline."""
        end = (period + 1) * self.period_ms
        return end, end + self.commit_deadline_ms


def allocation_choice(lease_id: str, entries: Iterable[str]) -> str:
    """The device the published allocation rule picks from candidate entries ``device_pub|idle_since_ms``:
    the longest idle (smallest ``idle_since_ms``), ties by the lowest ``SHA256(lease_id || device_pub)``."""

    def key(entry: str) -> tuple[int, bytes]:
        device_pub, idle = entry.split("|", 1)
        return int(idle), hashlib.sha256((lease_id + device_pub).encode("ascii")).digest()

    return min(entries, key=key).split("|", 1)[0]


def sample_leaves(leaves: Sequence[LedgerLeaf], *, key: bytes, period: int, size: int,
                  everything: bool) -> list[int]:
    """Indexes of the lease leaves to audit: all on dev networks, else the ``size`` ranked first by
    ``HMAC-SHA256(key, "<period>|<lease_id>")`` under this validator's secret ``key`` (see the module docstring)."""
    indexes = [i for i, leaf in enumerate(leaves) if leaf.kind is LeafKind.LEASE]
    if everything:
        return indexes
    ranked = sorted(indexes, key=lambda i: hmac.new(key, f"{period}|{leaves[i].lease_id}".encode(),
                                                    hashlib.sha256).digest())
    return sorted(ranked[:size])


class LedgerChecker:
    """Verifies the gateway's ledger and records period verdicts and fraud evidence."""

    def __init__(self, store: ValidatorStore, gateway: GatewayClient, metagraph: MetagraphCache, *,
                 settings: LedgerCheckSettings, clock_ms: Callable[[], int] | None = None) -> None:
        self._store = store
        self._gateway = gateway
        self._metagraph = metagraph
        self._settings = settings
        self._clock_ms = clock_ms or _now_ms  # the gateway's clock: periods settle by it
        self._sample_key: bytes | None = None
        self._trust: TrustDocument | None = None
        self._identities: dict[str, bytes] = {}
        self.gateway_reachable = False

    @property
    def gateway_key(self) -> str | None:
        return self._trust.gateway_key if self._trust else None

    @property
    def buyback_coldkey(self) -> str | None:
        """The buyback coldkey named by the verified trust message (or the configured one)."""
        if self._trust is not None:
            return self._trust.buyback_coldkey
        return self._settings.expected_buyback_coldkey

    # ------------------------------------------------------------------ trust

    async def refresh_trust(self) -> TrustDocument | None:
        """Fetch and verify the owner-signed trust message. Keeps the last good one on failure."""
        try:
            document = await self._gateway.trust()
            owner_coldkey = (await self._metagraph.get()).owner_coldkey
        except (GatewayError, ChainError) as exc:
            logger.info("trust refresh failed: %s", exc, extra={"event": "trust_unavailable"})
            return self._trust
        if not document.verify(owner_coldkey):
            logger.error("trust message is not signed by the subnet owner coldkey", extra={"event": "trust_bad_sig"})
            return self._trust
        expected = self._settings.expected_gateway_key
        if expected is not None and document.gateway_key != expected:
            logger.error("trust message names another gateway key than configured", extra={"event": "trust_mismatch"})
            return self._trust
        if self._trust is None or document.revision >= self._trust.revision:
            self._trust = document
        return self._trust

    # ------------------------------------------------------------------ one round

    async def check_once(self) -> dict[int, PeriodVerdict]:
        """One full round (see the module docstring). Returns the verdicts it persisted."""
        trust = await self.refresh_trust()
        try:
            head = await self._gateway.ledger_head()
            self.gateway_reachable = True
        except GatewayError as exc:
            self.gateway_reachable = False
            logger.info("ledger head unavailable: %s", exc, extra={"event": "ledger_head_unavailable"})
            head = None
        if head is not None:
            await self._ledger_from(head.period)
        if trust is not None and head is not None:
            await self._fetch_new_files(head.period, head.header_hash, trust.gateway_key)
        self._identities = await self._store.identity_keys()
        if trust is not None and self.gateway_reachable:
            await self._audit_files()  # before the verdicts: an audit answered now no longer holds its period back
        verdicts = await self._update_verdicts(head.period if head is not None else None)
        await self._index_card_leaves()
        await self._compare_hidden_leaves()
        return verdicts

    async def _ledger_from(self, head_period: int) -> int:
        stored = await self._store.get_meta(META_LEDGER_FROM)
        if stored is not None:
            return int(stored)
        start = max(0, head_period - self._settings.lookback_periods)
        await self._store.set_meta(META_LEDGER_FROM, str(start))
        return start

    async def _fetch_new_files(self, head_period: int, head_hash: str, gateway_key: str) -> None:
        start = await self._ledger_from(head_period)
        for period in range(start, head_period + 1):
            stored = await self._store.period_file(period)
            if stored is not None:
                if stored[2] != PeriodVerdict.GOOD.value:
                    continue  # the first file served for a period is final
                if await self._store.available_checked(period) is None:
                    await self._check_available(period, PeriodFile.model_validate_json(stored[1]))
                if period != head_period or stored[0] == head_hash:
                    continue  # refetch only when the head names another hash for a stored period (a fork)
            try:
                pf = await self._gateway.period_file(period)
            except GatewayError as exc:
                logger.info("period %d not fetched: %s", period, exc, extra={"period": period})
                continue
            if pf is not None:
                await self._ingest_file(period, pf, gateway_key, stored)

    async def _ingest_file(self, period: int, pf: PeriodFile, gateway_key: str,
                           stored: tuple[str, str, str] | None) -> None:
        verdict, check = verify_period_file(pf, gateway_key, expected_period=period,
                                            expected_period_ms=self._settings.period_ms,
                                            expected_netuid=self._settings.netuid)
        PERIODS.inc(verdict=verdict.value)
        now = _now_ms()
        if stored is not None and stored[0] != pf.header_hash and verdict is PeriodVerdict.GOOD \
                and stored[2] == PeriodVerdict.GOOD.value:
            await self._fraud(FRAUD_FORK_HEADER, str(period), period,
                              f"two signed headers for period {period}: {stored[0]} and {pf.header_hash}")
            return
        if stored is None:
            await self._store.put_period_file(period, pf.header_hash, pf.model_dump_json(), verdict.value, now)
            if verdict is not PeriodVerdict.GOOD:
                logger.warning("period file rejected: %s", "; ".join(check.problems)[:300],
                               extra={"event": "period_file_rejected", "period": period, "reason": verdict.value})
        if verdict is PeriodVerdict.GOOD:
            if pf.header.prev == ZERO_HASH and await self._store.get_meta(META_FIRST_LEDGER_PERIOD) is None \
                    and await self._store.period_file(period - 1) is None:  # a restart mid-ledger is no genesis
                await self._store.set_meta(META_FIRST_LEDGER_PERIOD, str(period))
            await self._store.note_verified_period(period)
            await self._store.note_gamma_count(period, pf.header.gamma_revenue_cum_uusd)
            await self._check_available(period, pf)

    async def _check_available(self, period: int, pf: PeriodFile) -> None:
        if await self._store.available_checked(period) is not None:
            return
        try:
            served = await self._gateway.available(period)
        except GatewayError as exc:
            logger.info("available set of period %d not fetched: %s", period, exc, extra={"period": period})
            return
        entries = verified_available(served, pf.header)
        await self._store.put_available(period, entries or (), entries is not None)
        if entries is None:
            logger.warning("available set does not match the header", extra={
                "event": "available_mismatch", "period": period})

    # ------------------------------------------------------------------ verdicts

    async def tracker(self) -> CommitmentTracker:
        """A commitment tracker rebuilt from the stored commitments and verified headers."""
        first = await self._store.get_meta(META_FIRST_LEDGER_PERIOD)
        tracker = CommitmentTracker(period_ms=self._settings.period_ms,
                                    commit_deadline_ms=self._settings.commit_deadline_ms,
                                    first_period=int(first) if first is not None else None)
        horizon = await self._horizon()
        for period, header_hash, block, ts_ms in await self._store.owner_commitments(min_period=horizon):
            tracker.observe(block, ts_ms, commitment_payload(period, header_hash))
        for period in await self._store.period_file_periods(min_period=horizon):
            stored = await self._store.period_file(period)
            if stored is not None and stored[2] == PeriodVerdict.GOOD.value:
                tracker.add_header(PeriodFile.model_validate_json(stored[1]).header)
        return tracker

    async def _horizon(self) -> int:
        """Oldest period still re-checked: ``kept_periods`` behind the newest stored period file, and never before
        the first period the checks keep (older verdicts are final and stay as persisted, or are pruned)."""
        newest = await self._store.newest_period_file()
        start = await self._store.meta_int(META_LEDGER_FROM) or 0
        return max(start, (newest or 0) - self._settings.kept_periods)

    async def _update_verdicts(self, head_period: int | None) -> dict[int, PeriodVerdict]:
        if await self._store.get_meta(META_LEDGER_FROM) is None:
            return {}
        tracker = await self.tracker()
        last = head_period
        latest = tracker.latest_commitment()
        if latest is not None:
            last = max(last if last is not None else latest.period, latest.period)
        if last is None:
            return {}
        for period in tracker.forked_periods():
            await self._fraud(FRAUD_FORK_COMMIT, str(period), period, f"two hashes claimed for period {period}")
        forked = {ref for kind, ref, _, _ in await self._store.fraud_evidence()
                  if kind in (FRAUD_FORK_HEADER, FRAUD_FORK_COMMIT)}
        horizon = await self._horizon()
        withheld = await self._withheld_periods(horizon)
        gaps = await self._store.scan_gaps()
        verdicts: dict[int, PeriodVerdict] = {}
        now = _now_ms()
        for period in range(horizon, last + 1):
            verdict = await self._period_verdict(period, tracker, forked, withheld, gaps)
            stored = await self._store.period_file(period)
            await self._store.put_period_verdict(period, verdict.value, stored[0] if stored else None, now)
            verdicts[period] = verdict
        return verdicts

    async def _period_verdict(self, period: int, tracker: CommitmentTracker, forked: set[str], withheld: set[int],
                              gaps: Sequence[GapRow]) -> PeriodVerdict:
        if str(period) in forked:
            return PeriodVerdict.FORKED
        stored = await self._store.period_file(period)
        if stored is not None and stored[2] != PeriodVerdict.GOOD.value:
            return PeriodVerdict(stored[2])
        verdict = tracker.verdict(period)
        if verdict is PeriodVerdict.GOOD:
            if await self._store.available_checked(period) is False:
                return PeriodVerdict.BAD_HEADER
            if period in withheld and self._clock_ms() >= self._settings.settled_ms(period):
                return PeriodVerdict.FILE_UNAVAILABLE  # a sampled audit is still not answered
        if verdict in GAP_VERDICTS:
            opens, closes = self._settings.commit_window_ms(period)
            if any(gap.start_ms <= closes and gap.end_ms >= opens for gap in gaps):
                return PeriodVerdict.UNKNOWN  # its commitment may be in blocks this validator could not read
        return verdict

    async def _withheld_periods(self, horizon: int) -> set[int]:
        """Periods with an audit the gateway has not answered; an audit withheld for a full window becomes fraud
        evidence."""
        periods: set[int] = set()
        window_ms = self._settings.window_periods * self._settings.period_ms
        for audit in await self._store.withheld_audits(min_period=horizon):
            periods.add(audit.period)
            if self._clock_ms() - audit.first_ms >= window_ms:
                await self._fraud(FRAUD_WITHHELD, f"{audit.period}:{audit.lease_id}:{audit.adj_seq}:{audit.kind}",
                                  audit.period, f"{audit.kind} audit of lease {audit.lease_id} withheld for a window")
        return periods

    async def _index_card_leaves(self) -> None:
        """Index the card lease leaves and card adjustments of every GOOD period not indexed yet (H.1)."""
        for period in await self._store.unindexed_good_periods():
            stored = await self._store.period_file(period)
            if stored is not None and stored[2] == PeriodVerdict.GOOD.value:
                await self._store.index_card_period(period, PeriodFile.model_validate_json(stored[1]).leaves)

    # ------------------------------------------------------------------ audits

    async def _audit_files(self) -> None:
        if self._sample_key is None:
            self._sample_key = await self._store.secret(META_SAMPLE_KEY)
        all_leases: list[LedgerLeaf] = []
        period_of: dict[str, int] = {}
        for period in await self._store.period_file_periods(min_period=await self._horizon()):
            stored = await self._store.period_file(period)
            if stored is None or stored[2] != PeriodVerdict.GOOD.value:
                continue
            pf = PeriodFile.model_validate_json(stored[1])
            for leaf in pf.leaves:
                if leaf.kind is LeafKind.LEASE:
                    all_leases.append(leaf)
                    period_of[leaf.lease_id] = period
            for index in sample_leaves(pf.leaves, key=self._sample_key, period=period,
                                       size=self._settings.sample_size, everything=self._settings.dev_network):
                await self._audit_receipts(period, index, pf.leaves[index])
                if pf.leaves[index].alloc is AllocMode.FILTER:
                    await self._audit_allocation(period, index, pf.leaves[index])
        for overlap in find_overlaps(all_leases):
            await self._fraud(FRAUD_OVERLAP, f"{overlap.first_lease_id}:{overlap.second_lease_id}",
                              period_of.get(overlap.second_lease_id),
                              f"two leases of device {overlap.device_pub} overlap")

    def _identity_spki(self, device_pub: str) -> bytes | None:
        return self._identities.get(device_pub)

    async def _audit_receipts(self, period: int, index: int, leaf: LedgerLeaf) -> None:
        if await self._store.leaf_audited(period, leaf.lease_id, leaf.adj_seq, AUDIT_RECEIPTS):
            return
        spki = self._identity_spki(leaf.device_pub)
        if spki is None:
            return  # a phone this validator never verified: nothing to check the signatures against
        try:
            receipts = await self._gateway.receipts(period, index)
        except GatewayRequestError as exc:
            if exc.status != 404:
                await self._withheld(period, leaf, AUDIT_RECEIPTS, exc)
                return
            receipts = []
        except GatewayError as exc:
            await self._withheld(period, leaf, AUDIT_RECEIPTS, exc)
            return
        verdict = verify_receipts(receipts, spki, leaf, self._settings.receipt_interval_ms,
                                  self._settings.tolerance_ms)
        detail = ",".join(r.value for r in verdict.reasons) or "ok"
        await self._store.put_leaf_audit(period, leaf.lease_id, leaf.adj_seq, AUDIT_RECEIPTS, verdict.ok, detail)
        if not verdict.ok:
            await self._fraud(FRAUD_RECEIPTS, f"{period}:{leaf.lease_id}", period, f"receipts: {detail}")

    async def _audit_allocation(self, period: int, index: int, leaf: LedgerLeaf) -> None:
        if await self._store.leaf_audited(period, leaf.lease_id, leaf.adj_seq, AUDIT_ALLOC):
            return
        try:
            entries = await self._gateway.candidates(period, index)
        except GatewayRequestError as exc:
            if exc.status != 404:
                await self._withheld(period, leaf, AUDIT_ALLOC, exc)
                return
            entries = None
        except GatewayError as exc:
            await self._withheld(period, leaf, AUDIT_ALLOC, exc)
            return
        problem = _allocation_problem(leaf, entries)
        await self._store.put_leaf_audit(period, leaf.lease_id, leaf.adj_seq, AUDIT_ALLOC, problem is None,
                                         problem or "ok")
        if problem is not None:
            await self._fraud(FRAUD_ALLOC, f"{period}:{leaf.lease_id}", period, f"allocation: {problem}")

    async def _compare_hidden_leaves(self) -> None:
        for job in await self._store.hidden_jobs(leaf_status=LeafStatus.PENDING):
            if job.leaf_period is None or job.lease_closed is None:
                continue
            stored = await self._store.period_file(job.leaf_period)
            if stored is None or stored[2] != PeriodVerdict.GOOD.value:
                continue
            closed = LeaseClosed.model_validate_json(job.lease_closed)
            published = PeriodFile.model_validate_json(stored[1])
            problem = await self._own_leaf_problem(closed, published)
            if problem is None:
                await self._store.set_leaf_status(job.lease_id, LeafStatus.MATCH)
                continue
            await self._store.set_leaf_status(job.lease_id, LeafStatus.MISMATCH)
            await self._fraud(FRAUD_HIDDEN_LEAF, job.lease_id, job.leaf_period, problem)

    async def _own_leaf_problem(self, closed: LeaseClosed, published: PeriodFile) -> str | None:
        own = closed.leaf
        if own is None:
            return None
        match = [leaf for leaf in published.leaves if leaf.lease_id == own.lease_id and leaf.kind is LeafKind.LEASE]
        if not match:
            return "own lease missing from the published period"
        if dumps(match[0]) != dumps(own):
            return f"published leaf {hash_canonical(match[0])[:16]} differs from LeaseClosed {hash_canonical(own)[:16]}"
        spki = self._identity_spki(own.device_pub)
        if spki is not None:
            verdict = verify_receipts(closed.receipts, spki, match[0], self._settings.receipt_interval_ms,
                                      self._settings.tolerance_ms)
            if not verdict.ok:
                return "own receipts do not verify: " + ",".join(r.value for r in verdict.reasons)
        return None

    async def _withheld(self, period: int, leaf: LedgerLeaf, kind: str, exc: GatewayError) -> None:
        """The gateway serves its ledger head but did not answer this audit: asked again next round, and counted
        against the period once it settles (see the module docstring)."""
        WITHHELD.inc(kind=kind)
        logger.info("%s audit of a leaf not answered: %s", kind, exc, extra={
            "event": "audit_withheld", "period": period, "lease_id": leaf.lease_id, "reason": kind})
        await self._store.put_withheld_audit(period, leaf.lease_id, leaf.adj_seq, kind, self._clock_ms())

    async def _fraud(self, kind: str, ref: str, period: int | None, detail: str) -> None:
        if await self._store.put_fraud(kind, ref, period, detail, _now_ms()):
            FRAUD.inc(kind=kind)
            logger.error("gateway fraud evidence: %s", detail, extra={"event": "gateway_fraud", "reason": kind,
                                                                      "period": period})


def verified_available(served: list[str], header: PeriodHeader) -> tuple[AvailableEntry, ...] | None:
    """The entries behind ``header.available_root`` (by ``device_pub``), or None when the served set is not the rooted
    one or breaks a rule of the available set (one well-formed entry per phone, none admitted longer than ``up_ms``)."""
    try:
        entries = tuple(sorted((AvailableEntry.parse(text) for text in served), key=lambda e: e.device_pub))
        rooted = len(served) == header.available_count and sorted_ascii_root(served) == header.available_root
    except ValueError:  # a malformed entry, or a MerkleError (non-ASCII or repeated strings)
        return None
    return entries if rooted and not available_problems(entries, header.up_ms) else None


def _allocation_problem(leaf: LedgerLeaf, entries: list[str] | None) -> str | None:
    if entries is None:
        return "candidates not served"
    if len(entries) != leaf.candidate_count:
        return f"{len(entries)} candidates served, leaf says {leaf.candidate_count}"
    try:
        if sorted_ascii_root(entries) != leaf.candidates_root:
            return "candidates do not match candidates_root"
        pubs = [entry.split("|", 1)[0] for entry in entries]
        if any("|" not in entry for entry in entries) or leaf.device_pub not in pubs:
            return "leased device is not among the candidates"
        chosen = allocation_choice(leaf.lease_id, entries)
    except (MerkleError, ValueError, ValidationError):
        return "candidates are malformed"
    if chosen != leaf.device_pub:
        return "the published rule picks another device"
    return None


def _now_ms() -> int:
    return int(time.time() * 1000)
