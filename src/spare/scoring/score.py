"""The validator's scoring function: one pure, deterministic call (docs/ARCHITECTURE.md §10).

:func:`score` reads only its :class:`~spare.scoring.inputs.ScoringInputs`. It does no I/O, reads no clock
and uses no randomness; all money and allocation maths is exact (integers and ``Fraction``), iteration is
sorted everywhere, and floats appear only in the final weights and display fields. Honest validators with
the same inputs therefore produce bit-identical weights, whatever order the inputs arrive in.
"""

from __future__ import annotations

import logging
from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from fractions import Fraction

from ..config import Economics
from ..protocol.status import DeviceVerdict, RejectReason
from .availability import (
    NO_PROBES,
    AvailabilityDevice,
    Probes,
    WindowTime,
    availability_scores,
    probe_counts,
    window_time,
)
from .dedupe import DedupeResult, dedupe
from .demand import demand_weights, weight_of
from .exact import ONE, ZERO, ratio
from .inputs import DeviceRecord, MinerBreakdown, ScoringInputs, ScoringResult, validate_inputs
from .refunds import Debtor, RefundCharges, charge_refunds, phone_holders
from .reliability import Reliability, pooled_reliability, reliability_by_device_id, reliability_for, usage_gate_open
from .usage import UsageDevice, UsageResult, compute_usage
from .weights import WeightResult, combine_weights, to_float_weights

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class _Window:
    """Intermediate results of one scoring run, shared by the per-miner rows."""

    econ: Economics
    verdicts: DedupeResult
    reasons: Mapping[str, tuple[RejectReason, ...]]  # device_pub -> reasons, owner devices included
    rel: Mapping[str, Reliability]
    time: WindowTime
    probes: Mapping[str, Probes]
    usage: UsageResult
    availability: Mapping[int, Fraction]
    combined: WeightResult
    float_weights: Mapping[int, float] | None


def score(inputs: ScoringInputs) -> ScoringResult:
    """Score one window and return the weights and the per-miner breakdown.

    Raises:
        ScoringInputError: if the inputs contradict themselves.
    """
    validate_inputs(inputs)
    econ = inputs.economics
    notes: list[str] = []

    devices, owned = _split_owner_devices(inputs, notes)
    verdicts = dedupe(devices, inputs.device_set_commits, inputs.current_attest_period, inputs.kid_bindings)
    eligible = tuple(d for d in devices if d.device_pub in verdicts.eligible)
    time = window_time(inputs.periods)
    reliabilities = reliability_by_device_id(inputs.hidden_jobs, econ, _real_leases(devices, time))
    rel = {d.device_pub: reliability_for(d.device_id, reliabilities, econ) for d in devices}
    dw = demand_weights(inputs.demand, econ)
    charges = _refund_charges(inputs, devices, verdicts.eligible)

    usage = compute_usage(
        periods=inputs.periods,
        card_periods=inputs.card_periods,
        devices={
            d.device_pub: UsageDevice(d.uid, d.miner_hotkey, d.demand_class)
            for d in eligible
            if usage_gate_open(rel[d.device_pub], econ)
        },
        dw=dw,
        burns=inputs.burns,
        card_burns=inputs.card_burns,
        debts_uusd=charges.debts_uusd,
        economics=econ,
        dev_network=inputs.dev_network,
        emission_rao=inputs.miner_emission_rao,
        tao_usd_uusd=inputs.tao_usd_uusd,
        gateway_fraud=inputs.gateway_fraud,
    )
    notes.extend(usage.notes)

    probes = probe_counts(inputs.probes, time)
    availability = availability_scores(
        {
            d.device_pub: AvailabilityDevice(
                uid=d.uid,
                time=time.time(d.device_pub),
                probes=probes.get(d.device_pub, NO_PROBES),
                demand_weight=weight_of(d.demand_class, dw),
                reliability=rel[d.device_pub].r,
                has_passed_job=rel[d.device_pub].passed > 0,
            )
            for d in eligible
        },
        econ,
    )
    combined = combine_weights(
        usage.alloc_rao, inputs.miner_emission_rao, availability, Counter(d.uid for d in eligible), usage.debts_rao
    )
    if combined.weights is None:
        notes.append("no eligible device: no weights")
    float_weights = None if combined.weights is None else to_float_weights(combined.weights)

    reasons = {**verdicts.reasons, **{d.device_pub: _owner_reasons(d) for d in owned}}
    window = _Window(econ, verdicts, reasons, rel, time, probes, usage, availability, combined, float_weights)
    by_uid: dict[int, list[DeviceRecord]] = defaultdict(list)
    for d in (*devices, *owned):
        by_uid[d.uid].append(d)
    for note in notes:
        logger.debug("scoring: %s", note)
    return ScoringResult(
        weights=float_weights,
        miners=tuple(_miner_row(uid, by_uid[uid], window) for uid in sorted(by_uid)),
        u_eff=combined.u_eff,
        usage_pool_rao=usage.pool_rao,
        usage_alloc_rao={uid: int(a) for uid, a in usage.alloc_rao.items() if a >= 1},
        rail_scales=usage.rail_scales,
        demand_weights=dw,
        notes=tuple(notes),
        unrecovered_refunds=charges.unrecovered,
        unrecovered_refunds_uusd=charges.unrecovered_uusd,
    )


def _refund_charges(inputs: ScoringInputs, devices: tuple[DeviceRecord, ...], eligible: frozenset[str]
                    ) -> RefundCharges:
    """The refunds as debts of their miner hotkeys' uids, then of the uids holding their phones now (never the
    owner's: its devices are not scored)."""
    device_ids = {**inputs.device_ids, **{d.device_pub: d.device_id for d in devices if d.verified_attest_periods}}
    uids = {hotkey: uid for hotkey, uid in {**inputs.hotkey_uids, **{d.miner_hotkey: d.uid for d in devices}}.items()
            if hotkey != inputs.owner_hotkey}
    return charge_refunds(inputs.refunds, device_ids=device_ids, holders=phone_holders(devices, eligible), uids=uids)


def _real_leases(devices: tuple[DeviceRecord, ...], time: WindowTime) -> dict[str, tuple[int, int]]:
    """``device_id → (ok, total)`` real leases that ended on its phones in the window's GOOD periods."""
    real: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for d in devices:
        leases, failures = time.leases.get(d.device_pub, (0, 0))
        if leases:
            real[d.device_id][0] += leases - failures
            real[d.device_id][1] += leases
    return {device_id: (ok, total) for device_id, (ok, total) in sorted(real.items())}


def _split_owner_devices(
    inputs: ScoringInputs, notes: list[str]
) -> tuple[tuple[DeviceRecord, ...], tuple[DeviceRecord, ...]]:
    """``(scored, owned)`` devices, each sorted by ``device_pub``.

    Devices on the owner hotkey are never scored (never pay the owner UID): they take no part in dedupe,
    usage or availability and are only reported, rejected with ``OWNER_HOTKEY``.
    """
    devices = tuple(sorted(inputs.devices, key=lambda d: d.device_pub))
    if inputs.owner_hotkey is None:
        return devices, ()
    owned = tuple(d for d in devices if d.miner_hotkey == inputs.owner_hotkey)
    if owned:
        notes.append(f"{len(owned)} device(s) on the owner hotkey are never scored")
    return tuple(d for d in devices if d.miner_hotkey != inputs.owner_hotkey), owned


def _owner_reasons(device: DeviceRecord) -> tuple[RejectReason, ...]:
    """``OWNER_HOTKEY`` plus the device's own standing reasons, sorted like dedupe's reasons."""
    return tuple(sorted({RejectReason.OWNER_HOTKEY, *device.reasons}, key=lambda r: r.value))


def _miner_row(uid: int, mine: list[DeviceRecord], w: _Window) -> MinerBreakdown:
    ok = [d for d in mine if d.device_pub in w.verdicts.eligible]
    duplicates = sum(1 for d in mine if RejectReason.DUPLICATE in w.reasons[d.device_pub])
    by_device_id = {d.device_id: w.rel[d.device_pub] for d in ok}
    pooled = pooled_reliability((by_device_id[i] for i in sorted(by_device_id)), w.econ)
    probes_ok = sum(w.probes.get(d.device_pub, NO_PROBES).ok for d in ok)
    probes_total = sum(w.probes.get(d.device_pub, NO_PROBES).total for d in ok)
    admitted_ms = sum(w.time.admitted_ms.get(d.device_pub, 0) for d in ok)
    return MinerBreakdown(
        uid=uid,
        hotkey=mine[0].miner_hotkey,
        verified_devices=len(ok),
        duplicate_devices=duplicates,
        rejected_devices=len(mine) - len(ok) - duplicates,
        devices=tuple(_device_verdict(d, w) for d in sorted(mine, key=lambda d: d.device_pub)),
        reliability=pooled.r,
        tests_passed=pooled.passed,
        tests_total=pooled.total,
        probes_ok=probes_ok,
        probes_total=probes_total,
        uptime=ratio(admitted_ms, len(ok) * w.time.up_ms),
        gated=bool(ok) and not any(usage_gate_open(w.rel[d.device_pub], w.econ) for d in ok),
        usage_uusd=w.usage.amounts_uusd.get(uid, 0),
        usage_score=w.usage.scores.get(uid, ZERO),
        usage_cap_rao=w.usage.caps_rao.get(uid, ZERO),
        usage_alloc_rao=w.usage.alloc_rao.get(uid, ZERO),
        availability_score=w.availability.get(uid, ZERO),
        availability_frac=w.combined.availability_frac.get(uid, ZERO),
        weight=0.0 if w.float_weights is None else w.float_weights.get(uid, 0.0),
        burn_scales=w.usage.miner_scales.get(uid, {}),
        usage_debt_uusd=_charged(uid, w.usage.debts_uusd, w.combined.passed),
        usage_debt_rao=_charged(uid, w.usage.debts_rao, w.combined.passed),
    )


def _charged(uid: int, debts: Mapping[Debtor, Fraction], passed: Mapping[Debtor, Fraction]) -> Fraction:
    """What ``uid`` is charged of ``debts``: where it is charged first all but the share passed on (``passed``), and
    that share of the debts passed on to it."""
    charged = ZERO
    for (first, second), debt in debts.items():
        share = passed.get((first, second), ZERO)
        if first == uid:
            charged += (ONE - share) * debt
        elif second == uid:
            charged += share * debt
    return charged


def _device_verdict(device: DeviceRecord, w: _Window) -> DeviceVerdict:
    return DeviceVerdict(
        device_pub=device.device_pub,
        ok=device.device_pub in w.verdicts.eligible,
        reasons=list(w.reasons[device.device_pub]),
        shadow_reasons=sorted(set(device.shadow_reasons), key=lambda r: r.value),
    )
