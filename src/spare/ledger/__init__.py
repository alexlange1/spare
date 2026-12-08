"""The gateway's signed usage ledger: leaves, receipts, period files and commitment tracking (D4, D7).

Shared by the gateway (which writes it) and validators (which check it) so both compute identical bytes.
"""

from .commitments import CommitmentTracker, ObservedCommitment
from .errors import LeafBuildError, LedgerError, PeriodBuildError
from .leaves import (
    BuiltLeaf,
    Candidate,
    LeaseFacts,
    available_root,
    billed_amount_uusd,
    build_adjustment_leaf,
    build_lease_leaf,
    candidates_root,
    iso_week,
    payment_ref,
    renter_pseudonym,
)
from .period import (
    PeriodBuilder,
    PeriodCheck,
    leaves_root,
    order_leaves,
    period_bounds,
    revenue_by_rail,
    revenue_matches,
    verify_period_file,
)
from .receipts import (
    Overlap,
    PrefixResult,
    ReceiptContext,
    ReceiptVerdict,
    find_overlaps,
    receipts_root,
    valid_prefix,
    verify_receipts,
)

__all__ = [
    "BuiltLeaf",
    "Candidate",
    "CommitmentTracker",
    "LeafBuildError",
    "LeaseFacts",
    "LedgerError",
    "ObservedCommitment",
    "Overlap",
    "PeriodBuildError",
    "PeriodBuilder",
    "PeriodCheck",
    "PrefixResult",
    "ReceiptContext",
    "ReceiptVerdict",
    "available_root",
    "billed_amount_uusd",
    "build_adjustment_leaf",
    "build_lease_leaf",
    "candidates_root",
    "find_overlaps",
    "iso_week",
    "leaves_root",
    "order_leaves",
    "payment_ref",
    "period_bounds",
    "receipts_root",
    "renter_pseudonym",
    "revenue_by_rail",
    "revenue_matches",
    "valid_prefix",
    "verify_period_file",
    "verify_receipts",
]
