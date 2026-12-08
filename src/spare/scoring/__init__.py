"""Spare scoring: the validator's pure, deterministic scoring function (docs/ARCHITECTURE.md §10).

Entry point: :func:`score` maps :class:`ScoringInputs` to a :class:`ScoringResult` (weights by uid, the
per-miner breakdown for ``protocol.status.MinerScore``, ``u_eff``, the usage allocation in rao and notes).
"""

from .availability import (
    AvailabilityDevice,
    Probes,
    WindowTime,
    availability_scores,
    device_availability,
    probe_counts,
    window_time,
)
from .dedupe import DedupeResult, RunInfo, commitment_run, dedupe, kid_conflicts
from .demand import demand_weight, demand_weights, distinct_renters_lower_bound, window_demand
from .exact import to_fraction
from .inputs import (
    CardBurn,
    DeviceRecord,
    DeviceSetCommit,
    HiddenJobResult,
    KidBinding,
    MinerBreakdown,
    PeriodLedger,
    ProbeResult,
    RailBurn,
    Refund,
    ScoringInputError,
    ScoringInputs,
    ScoringResult,
    validate_inputs,
)
from .refunds import DEBT_LOOKBACK_WINDOWS, RefundCharges, charge_refunds, phone_holders
from .reliability import Reliability, reliability_by_device_id, reliability_score, usage_gate_open
from .score import score
from .usage import UsageDevice, UsageResult, card_coverage, compute_usage, rail_scale, usage_pool, water_fill
from .weights import ELIGIBILITY_FLOOR, WeightResult, combine_weights, to_float_weights

__all__ = [
    "DEBT_LOOKBACK_WINDOWS",
    "ELIGIBILITY_FLOOR",
    "AvailabilityDevice",
    "CardBurn",
    "DedupeResult",
    "DeviceRecord",
    "DeviceSetCommit",
    "HiddenJobResult",
    "KidBinding",
    "MinerBreakdown",
    "PeriodLedger",
    "ProbeResult",
    "Probes",
    "RailBurn",
    "Refund",
    "RefundCharges",
    "Reliability",
    "RunInfo",
    "ScoringInputError",
    "ScoringInputs",
    "ScoringResult",
    "UsageDevice",
    "UsageResult",
    "WeightResult",
    "WindowTime",
    "availability_scores",
    "card_coverage",
    "charge_refunds",
    "combine_weights",
    "commitment_run",
    "compute_usage",
    "dedupe",
    "demand_weight",
    "demand_weights",
    "device_availability",
    "distinct_renters_lower_bound",
    "kid_conflicts",
    "phone_holders",
    "probe_counts",
    "rail_scale",
    "reliability_by_device_id",
    "reliability_score",
    "score",
    "to_float_weights",
    "to_fraction",
    "usage_gate_open",
    "usage_pool",
    "validate_inputs",
    "water_fill",
    "window_demand",
    "window_time",
]
