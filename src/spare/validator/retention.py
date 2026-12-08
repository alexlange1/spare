"""How long the validator keeps what it stores, and the pruning that enforces it (lead decision H.2).

Every horizon is counted back from the current scoring window (:class:`~spare.validator.runner.ScoringWindow`), so
it follows chain time and covers what the next rounds read:

================================================  ============================================================
data                                              kept from
================================================  ============================================================
emission snapshots, block timestamps, buyback     one emission stride before the window's start block (the
events, scan gaps, commitment watch rows, weight  window's chain reads; the newest successful weight set always
sets                                              stays)
ledger periods: period files, verdicts,           ``2 × lookback`` periods behind the window (lookback = window +
available sets, audits, withheld audits, fraud    settlement + 2): the ledger checks re-judge that far back, and
evidence, ``sp1`` commitments                     the gamma check reads the period before the window
probes                                            the period before the window
hidden jobs                                       :data:`~spare.validator.runner.RELIABILITY_LOOKBACK_WINDOWS`
                                                  windows (reliability)
bundle verdicts, ``sd1`` commitments, ``K_id``    :data:`~spare.validator.runner.DEVICE_HISTORY_PERIODS`
bindings                                          attestation periods (keeper runs); a binding goes with its
                                                  phone's last verdict
card lease index                                  :data:`~spare.validator.adjustments.CARD_INDEX_DAYS` days (refund
                                                  checks)
================================================  ============================================================

Stored bundles (4 attestation periods) and announcements (3) are pruned by the bundle service. Pruning also raises
the ledger checks' first period and the chain scan's floor, so nothing pruned is fetched or walked again.
"""

from __future__ import annotations

import logging

from ..config import Timing
from .adjustments import card_floor
from .chainwatch import emission_stride
from .runner import DEVICE_HISTORY_PERIODS, RELIABILITY_LOOKBACK_WINDOWS, ScoringWindow, WeightRunner
from .store import PruneFloors, ValidatorStore

logger = logging.getLogger(__name__)


def prune_floors(window: ScoringWindow, timing: Timing) -> PruneFloors:
    """The oldest data still needed while ``window`` is the scoring window (see the module docstring)."""
    lookback = timing.window_periods + timing.settlement_periods + 2
    span_ms = window.end_ms - window.start_ms
    return PruneFloors(
        block=window.start_block - emission_stride(timing.attest_period_blocks),
        period=window.last_period + timing.settlement_periods - 2 * lookback,
        probe_period=window.first_period - 1,
        job_ms=window.end_ms - RELIABILITY_LOOKBACK_WINDOWS * span_ms - timing.ledger_period_ms,
        attest_period=window.current_attest_period - DEVICE_HISTORY_PERIODS - 1,
        card_period=card_floor(window.last_period, timing.ledger_period_ms))


class Pruner:
    """Drops what the validator no longer needs, once per call (the service runs it periodically)."""

    def __init__(self, store: ValidatorStore, runner: WeightRunner, timing: Timing) -> None:
        self._store = store
        self._runner = runner
        self._timing = timing

    async def prune_once(self) -> dict[str, int]:
        """Prune below the current window's floors. Returns the deleted rows per table (empty before the first
        settled period)."""
        window = await self._runner.window()
        if window is None:
            return {}
        deleted = await self._store.prune(prune_floors(window, self._timing))
        if deleted:
            logger.info("pruned %d rows", sum(deleted.values()), extra={"event": "store_pruned",
                                                                         "period": window.last_period,
                                                                         "deleted": deleted})
        return deleted
