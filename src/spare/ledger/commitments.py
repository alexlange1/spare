"""On-chain ledger commitments and per-period verdicts (D4). Pure logic, no I/O.

The gateway and validators feed a :class:`CommitmentTracker` with what they observed:

* every commitment the owner hotkey wrote (block, the block's chain timestamp, the raw payload), and
* every period header they verified (signature checked with :func:`spare.ledger.period.verify_period_file`).

A commitment ``sp1|q|h`` *claims* hash ``h`` for period ``q`` and, by walking ``prev`` links through
known headers, the hashes of earlier periods. Each claim carries the timestamp of the earliest commitment
that makes it. For period ``P``, in order of precedence:

* ``FORKED``: two different hashes claimed for ``P``, or two different signed headers served for ``P``
  (gateway fraud);
* ``MISSING_COMMIT``: nothing claims ``P`` and no later period is committed;
* ``UNCHAINED``: a later period is committed but its ``prev`` chain does not reach ``P`` with the known
  headers, or ``P``'s header does not link to the served header of ``P - 1`` (or breaks the genesis rule);
* ``FILE_UNAVAILABLE``: ``P`` is claimed but no verified header for it is known;
* ``HASH_MISMATCH``: the served header's hash differs from the claimed one;
* ``LATE_COMMIT``: the earliest claim landed in a block whose timestamp is after
  ``period_end_ms + commit_deadline_ms`` (chain time, never a local clock);
* ``GOOD`` otherwise.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass

from ..crypto.canonical import hash_canonical
from ..protocol.common import ZERO_HASH
from ..protocol.ledger import PeriodHeader, parse_commitment_payload
from ..protocol.status import PeriodVerdict
from .errors import LedgerError

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ObservedCommitment:
    """One parsed ``sp1|<period>|<header_hash>`` commitment and where it landed on chain."""

    period: int
    header_hash: str
    block: int
    block_timestamp_ms: int


class CommitmentTracker:
    """Collects commitments and verified headers and decides each period's verdict."""

    def __init__(self, *, period_ms: int, commit_deadline_ms: int, first_period: int | None = None) -> None:
        """``first_period`` is the gateway's first ledger period when known: its header must have
        ``prev == ZERO_HASH`` and no later header may."""
        if period_ms <= 0 or commit_deadline_ms < 0:
            raise LedgerError("period_ms must be > 0 and commit_deadline_ms >= 0")
        self._period_ms = period_ms
        self._deadline_ms = commit_deadline_ms
        self._first_period = first_period
        self._commitments: set[ObservedCommitment] = set()
        self._headers: dict[str, PeriodHeader] = {}
        self._served: dict[int, set[str]] = {}
        self._claims_cache: dict[int, dict[str, int]] | None = None

    # ---- input ---------------------------------------------------------------------------------

    def observe(self, block: int, block_timestamp_ms: int, data: str) -> ObservedCommitment | None:
        """Record one owner-hotkey commitment. Payloads that are not ledger commitments are ignored (None).
        Observing the same commitment twice is harmless."""
        parsed = parse_commitment_payload(data)
        if parsed is None:
            logger.debug("ignoring non-ledger commitment", extra={"block": block})
            return None
        commitment = ObservedCommitment(parsed[0], parsed[1], block, block_timestamp_ms)
        if commitment not in self._commitments:
            self._commitments.add(commitment)
            self._claims_cache = None
        return commitment

    def add_header(self, header: PeriodHeader) -> str:
        """Record a verified header (its signature must already be checked). Returns its hash."""
        if header.period_ms != self._period_ms:
            raise LedgerError(f"header period_ms {header.period_ms} differs from {self._period_ms}")
        header_hash = hash_canonical(header)
        if header_hash not in self._headers:
            self._headers[header_hash] = header
            self._served.setdefault(header.period, set()).add(header_hash)
            self._claims_cache = None
        return header_hash

    # ---- queries ---------------------------------------------------------------------------------

    def deadline_ms(self, period: int) -> int:
        """Latest chain timestamp at which a commitment still covers ``period`` in time."""
        return (period + 1) * self._period_ms + self._deadline_ms

    def claims(self, period: int) -> dict[str, int]:
        """Hashes claimed on chain for ``period`` (directly or through ``prev`` links) -> earliest timestamp."""
        return dict(self._claims().get(period, {}))

    def attested_hash(self, period: int) -> str | None:
        """The single hash the chain attests for ``period``, or None if there is none or a fork."""
        claimed = self._claims().get(period, {})
        return next(iter(claimed)) if len(claimed) == 1 else None

    def latest_commitment(self) -> ObservedCommitment | None:
        """Direct commitment of the highest period (earliest one if repeated)."""
        if not self._commitments:
            return None
        return min(self._commitments, key=lambda c: (-c.period, c.block_timestamp_ms, c.block))

    def forked_periods(self) -> list[int]:
        """Periods with two different claimed hashes or two different served headers."""
        claims = self._claims()
        periods = {p for p, hashes in claims.items() if len(hashes) > 1}
        periods |= {p for p, hashes in self._served.items() if len(hashes) > 1}
        return sorted(periods)

    @property
    def gateway_fraud(self) -> bool:
        """True once any period is forked."""
        return bool(self.forked_periods())

    def verdict(self, period: int) -> PeriodVerdict:
        """Verdict for one period from everything observed so far (see the module docstring)."""
        claimed = self._claims().get(period, {})
        served = self._served.get(period, set())
        if len(claimed) > 1 or len(served) > 1:
            return PeriodVerdict.FORKED
        if not claimed:
            later = any(c.period > period for c in self._commitments)
            return PeriodVerdict.UNCHAINED if later else PeriodVerdict.MISSING_COMMIT
        ((header_hash, first_ts),) = claimed.items()
        if not served:
            return PeriodVerdict.FILE_UNAVAILABLE
        if header_hash not in served:
            return PeriodVerdict.HASH_MISMATCH
        if not self._linked(period, self._headers[header_hash]):
            return PeriodVerdict.UNCHAINED
        if first_ts > self.deadline_ms(period):
            return PeriodVerdict.LATE_COMMIT
        return PeriodVerdict.GOOD

    def verdicts(self, periods: Iterable[int]) -> dict[int, PeriodVerdict]:
        """:meth:`verdict` for several periods."""
        return {p: self.verdict(p) for p in periods}

    # ---- internals -------------------------------------------------------------------------------

    def _linked(self, period: int, header: PeriodHeader) -> bool:
        if self._first_period is not None:
            if period == self._first_period:
                return header.prev == ZERO_HASH
            if period > self._first_period and header.prev == ZERO_HASH:
                return False
        before = self._served.get(period - 1)
        return not before or header.prev in before

    def _claims(self) -> dict[int, dict[str, int]]:
        if self._claims_cache is None:
            self._claims_cache = self._walk_claims()
        return self._claims_cache

    def _walk_claims(self) -> dict[int, dict[str, int]]:
        """Walk every commitment down its prev chain, earliest commitment first. A walk stops at a
        (period, hash) an earlier commitment already claimed, so the total work is linear in the headers."""
        claims: dict[int, dict[str, int]] = {}
        for c in sorted(self._commitments, key=lambda c: (c.block_timestamp_ms, c.block, c.period, c.header_hash)):
            period, current = c.period, c.header_hash
            while period >= 0:
                slot = claims.setdefault(period, {})
                if current in slot:
                    break
                slot[current] = c.block_timestamp_ms
                header = self._headers.get(current)
                if header is None or header.period != period or header.prev == ZERO_HASH:
                    break
                period, current = period - 1, header.prev
        return claims
