"""Typed inputs and outputs of the validator's scoring function (docs/ARCHITECTURE.md §10).

Everything here is an immutable value. The validator gathers these from its own tables (bundle verdicts,
device-set commitments, hidden-job leases, probes, period verdicts) and from chain reads pinned to the
window-end block, then calls :func:`spare.scoring.score`. The result depends only on these values, never
on their order, the clock or randomness.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from fractions import Fraction

from ..config import Economics
from ..protocol.ledger import AvailableEntry, DemandStat, LeafKind, LedgerLeaf, Rail, available_problems
from ..protocol.status import DeviceVerdict, MinerScore, PeriodVerdict, ProbeOutcome, RejectReason


class ScoringInputError(ValueError):
    """The inputs contradict themselves (for example one ``device_pub`` listed twice)."""


# ---------------------------------------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class DeviceRecord:
    """One phone as the validator knows it (one ``device_pub`` = one ``K_id`` bound to one hotkey).

    Attributes:
        device_pub: public pseudonym, SHA256 over ``SPKI(K_id)``.
        device_id: private dedupe id derived from the attested serial (the same phone keeps it across
            hotkeys).
        miner_hotkey: hotkey the bundle binds the phone to.
        uid: that hotkey's UID at the window-end block.
        demand_class: the attested model slug (``protocol.common.demand_class``).
        verified_attest_periods: attestation periods with a bundle that passed every enforced rule.
        reasons: enforced rejection reasons currently standing against this device (for example a
            revocation found after the bundle was accepted). Any reason makes the device ineligible.
        shadow_reasons: shadow-mode findings, reported but never scored.
    """

    device_pub: str
    device_id: str
    miner_hotkey: str
    uid: int
    demand_class: str
    verified_attest_periods: frozenset[int] = frozenset()
    reasons: tuple[RejectReason, ...] = ()
    shadow_reasons: tuple[RejectReason, ...] = ()


@dataclass(frozen=True)
class DeviceSetCommit:
    """A miner's ``sd1|<attest_period>|<count>|<root>`` commitment, resolved to the device_pubs it covers.

    The validator resolves the root against the device set it saw (the RFC 6962 root over the sorted
    ``device_pub`` strings) and passes only commitments whose root it could reproduce.
    """

    miner_hotkey: str
    attest_period: int
    block: int
    device_pubs: frozenset[str]


@dataclass(frozen=True)
class KidBinding:
    """A ``K_id`` (``device_pub``) bound to a ``device_id`` by an ``ok``, unrevoked verdict for ``attest_period``:
    the validator passes one per such verdict within its history (lead decision P)."""

    device_pub: str
    device_id: str
    attest_period: int


@dataclass(frozen=True)
class HiddenJobResult:
    """Outcome of one of this validator's hidden-job leases.

    ``passed`` is False for a failed check and for ``LeaseFailed``, ``DEVICE_LOST`` or ``HOST_ERROR``.
    """

    lease_id: str
    device_id: str
    passed: bool


@dataclass(frozen=True)
class ProbeResult:
    """One liveness nonce sent to a device in ledger period ``period``.

    It counts only if that period is GOOD and the gateway found the device admitted in it; ``UNKNOWN`` probes (no
    path reachable) never count.
    """

    nonce: str
    device_pub: str
    outcome: ProbeOutcome
    period: int


@dataclass(frozen=True)
class PeriodLedger:
    """One ledger period with the validator's verdict on it.

    ``revenue_uusd`` is the header's claimed revenue by rail name. ``up_ms`` is how long the gateway's ledger
    ticker ran in the period and ``available`` each phone's admitted time and lease ends (its verified available
    set); pass ``up_ms`` 0 and no entries when the available set is not verified. Leaves, claims and availability
    of a period count only when its verdict is ``GOOD``. Only lease leaves earn usage; refunds (adjustment leaves)
    are charged from :attr:`ScoringInputs.refunds`.
    """

    period: int
    verdict: PeriodVerdict
    leaves: tuple[LedgerLeaf, ...] = ()
    revenue_uusd: Mapping[str, int] = field(default_factory=dict)
    up_ms: int = 0
    available: tuple[AvailableEntry, ...] = ()


@dataclass(frozen=True)
class RailBurn:
    """Verified buy-and-burn of a pooled rail over the window: gamma (the claimed revenue of the window × β once the
    gateway's cumulative gamma claims are verified against the gamma spent at its service hotkey) and, on dev
    networks, fake. ``rao`` is the TAO spent on the burn and ``uusd`` its USD value used for the scale. Card burns name
    the miner they were made for: :class:`CardBurn`."""

    rail: Rail
    rao: int
    uusd: int


@dataclass(frozen=True)
class CardBurn:
    """An ``AddStakeBurn`` by the buyback coldkey for one miner's card revenue of the ledger periods
    ``[first_period, last_period]`` (its header listing, :class:`~spare.protocol.ledger.BuybackRef`).

    ``rao`` is what it burned and ``uusd`` that at TAO/USD. ``revenue_uusd`` is the miner's gross card lease revenue in
    the GOOD periods of the range, so the burn backs the share ``min(1, uusd / (β × revenue_uusd))`` of every card leaf
    in it (its coverage, lead decision N.5).
    """

    miner_hotkey: str
    rao: int
    uusd: int
    first_period: int
    last_period: int
    revenue_uusd: int


@dataclass(frozen=True)
class Refund:
    """A card refund: an adjustment leaf (``amount_uusd`` ≤ 0) of a GOOD period of the debt lookback that checks out
    against the card lease it corrects (ARCHITECTURE §7 "Refund checks"), naming that lease's miner and phone."""

    lease_id: str
    adj_seq: int
    period: int
    miner_hotkey: str
    device_pub: str
    amount_uusd: int


@dataclass(frozen=True)
class ScoringInputs:
    """Everything :func:`spare.scoring.score` reads.

    Attributes:
        economics: the economic constants (β, κ, gates, demand caps).
        dev_network: True on mock/local; only then does the ``fake`` rail count.
        current_attest_period: attestation period of the window-end block.
        miner_emission_rao: realized miner emission ``E`` over the window, in rao of TAO.
        tao_usd_uusd: micro-USD per TAO at the window-end block, or None without an oracle (no usage pay).
        periods: the scoring window: availability, real leases, and the usage of every rail but card.
        card_periods: the card usage periods, the window shifted back by
            :func:`~spare.protocol.ledger.card_usage_delay`: their card lease leaves earn usage, scaled by the
            coverage of the burn that covers each one's period (``card_burns``).
        burns: the pooled rails' verified burns (gamma, fake).
        card_burns: the buyback coldkey's burns naming miners, with the periods each covers.
        refunds: the checked card refunds of the debt lookback (the :data:`~spare.scoring.refunds.DEBT_LOOKBACK_WINDOWS`
            windows ending with the card periods); each charges 1/7 of itself in this window.
        device_ids: ``device_pub → device_id`` of every phone the validator verified within its history, so a refund
            of an old ``device_pub`` finds the phone (refunds follow the phone).
        hotkey_uids: every registered hotkey's uid at the window-end block (a refund is charged to its miner hotkey's
            uid first).
        demand: demand class → the gateway's distinct-renter stats over the demand window. Prefer one
            window-level stat per class from the latest GOOD header's ``demand_window``; without it, every
            GOOD header's per-period ``demand`` (see :mod:`spare.scoring.demand` and
            :func:`spare.scoring.demand.window_demand`).
        owner_hotkey: devices under this hotkey are never scored (never pay the owner UID); they are
            reported with ``RejectReason.OWNER_HOTKEY``.
        gateway_fraud: a fork or a hidden-job leaf mismatch was proven; usage is zero for the window.
    """

    economics: Economics
    dev_network: bool
    current_attest_period: int
    miner_emission_rao: int
    tao_usd_uusd: int | None
    devices: tuple[DeviceRecord, ...] = ()
    device_set_commits: tuple[DeviceSetCommit, ...] = ()
    kid_bindings: tuple[KidBinding, ...] = ()
    hidden_jobs: tuple[HiddenJobResult, ...] = ()
    probes: tuple[ProbeResult, ...] = ()
    periods: tuple[PeriodLedger, ...] = ()
    card_periods: tuple[PeriodLedger, ...] = ()
    burns: tuple[RailBurn, ...] = ()
    card_burns: tuple[CardBurn, ...] = ()
    refunds: tuple[Refund, ...] = ()
    device_ids: Mapping[str, str] = field(default_factory=dict)
    hotkey_uids: Mapping[str, int] = field(default_factory=dict)
    demand: Mapping[str, tuple[DemandStat, ...]] = field(default_factory=dict)
    owner_hotkey: str | None = None
    gateway_fraud: bool = False


# ---------------------------------------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class MinerBreakdown:
    """Per-miner scoring detail; exact values plus the final float weight."""

    uid: int
    hotkey: str
    verified_devices: int
    duplicate_devices: int
    rejected_devices: int
    devices: tuple[DeviceVerdict, ...]
    reliability: Fraction
    tests_passed: int
    tests_total: int
    probes_ok: int
    probes_total: int
    uptime: Fraction  # admitted share of the gateway's up time, averaged over the eligible devices
    gated: bool
    usage_uusd: int
    usage_score: Fraction
    usage_cap_rao: Fraction
    usage_alloc_rao: Fraction
    availability_score: Fraction
    availability_frac: Fraction
    weight: float
    burn_scales: Mapping[str, Fraction] = field(default_factory=dict)  # rail -> s of the rails it earned on
    # the refunds charged to it in this window (1/7 of each; as the holder of a refunded phone, the share its
    # earner's weight could not absorb)
    usage_debt_uusd: Fraction = Fraction(0)
    usage_debt_rao: Fraction = Fraction(0)  # that debt as usage pay, deducted from its weight

    def to_miner_score(self) -> MinerScore:
        """The public status row (``protocol.status.MinerScore``) for this miner."""
        return MinerScore(
            uid=self.uid,
            hotkey=self.hotkey,
            verified_devices=self.verified_devices,
            duplicate_devices=self.duplicate_devices,
            rejected_devices=self.rejected_devices,
            devices=list(self.devices),
            reliability=float(self.reliability),
            tests_passed=self.tests_passed,
            tests_total=self.tests_total,
            probes_ok=self.probes_ok,
            probes_total=self.probes_total,
            uptime=float(self.uptime),
            gated=self.gated,
            usage_uusd=self.usage_uusd,
            usage_alloc_rao=int(self.usage_alloc_rao),
            availability_frac=float(self.availability_frac),
            weight=self.weight,
            burn_scales={rail: float(scale) for rail, scale in sorted(self.burn_scales.items())},
            usage_debt_uusd=int(self.usage_debt_uusd),
        )


@dataclass(frozen=True)
class ScoringResult:
    """Output of :func:`spare.scoring.score`.

    Attributes:
        weights: uid → weight summing to 1, or None when no device is eligible (set no weights).
        miners: per-miner breakdown, sorted by uid.
        u_eff: share of miner emission paid as usage (``ΣA / E``).
        usage_pool_rao: the usage pool ``U``.
        usage_alloc_rao: uid → usage allocation in whole rao (rounded down), for miners with any.
        rail_scales: rail name → verified-burn scale ``s_rail`` of the pooled rails (per-miner scales are in the
            miners' ``burn_scales``).
        demand_weights: demand class → demand weight ``dw``.
        notes: human-readable remarks about excluded data, in a deterministic order.
        unrecovered_refunds: refunds of the debt lookback that nobody can be charged for (their miner hotkey holds
            no uid and no scored device holds their phone), and ``unrecovered_refunds_uusd`` their amount.
    """

    weights: Mapping[int, float] | None
    miners: tuple[MinerBreakdown, ...]
    u_eff: Fraction
    usage_pool_rao: Fraction
    usage_alloc_rao: Mapping[int, int]
    rail_scales: Mapping[str, Fraction]
    demand_weights: Mapping[str, Fraction]
    notes: tuple[str, ...]
    unrecovered_refunds: int = 0
    unrecovered_refunds_uusd: int = 0

    def miner_scores(self) -> list[MinerScore]:
        """Every miner's public status row, sorted by uid."""
        return [m.to_miner_score() for m in self.miners]


# ---------------------------------------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------------------------------------


def _require_unique(keys: Iterable[object], what: str) -> None:
    seen: set[object] = set()
    for key in keys:
        if key in seen:
            raise ScoringInputError(f"duplicate {what}: {key!r}")
        seen.add(key)


def _check_identities(devices: tuple[DeviceRecord, ...]) -> None:
    _require_unique((d.device_pub for d in devices), "device_pub")
    uid_of: dict[str, int] = {}
    hotkey_of: dict[int, str] = {}
    for d in sorted(devices, key=lambda d: d.device_pub):
        if d.uid < 0:
            raise ScoringInputError(f"negative uid {d.uid}")
        if uid_of.setdefault(d.miner_hotkey, d.uid) != d.uid:
            raise ScoringInputError(f"hotkey {d.miner_hotkey} appears with two uids")
        if hotkey_of.setdefault(d.uid, d.miner_hotkey) != d.miner_hotkey:
            raise ScoringInputError(f"uid {d.uid} appears with two hotkeys")


def _check_periods(periods: tuple[PeriodLedger, ...]) -> None:
    _require_unique((p.period for p in periods), "ledger period")
    for p in periods:
        for leaf in p.leaves:
            if leaf.period != p.period:
                raise ScoringInputError(f"leaf {leaf.lease_id} has period {leaf.period}, listed under {p.period}")
        for rail, amount in p.revenue_uusd.items():
            if amount < 0:
                raise ScoringInputError(f"negative claimed revenue {amount} on rail {rail} in period {p.period}")
        problems = available_problems(p.available, p.up_ms)
        if p.up_ms < 0 or problems:
            raise ScoringInputError(f"available set of period {p.period}: {'; '.join(problems) or 'negative up_ms'}")


def _check_card(inputs: ScoringInputs) -> None:
    """Card burns and refunds are well formed, and no burn claims less revenue for its range than the card periods
    show (its coverage would otherwise pay more than it burned)."""
    seen: dict[tuple[str, int], int] = defaultdict(int)  # (hotkey, period) -> gross card lease revenue
    for p in inputs.card_periods:
        if p.verdict is PeriodVerdict.GOOD:
            for leaf in p.leaves:
                if leaf.rail is Rail.CARD and leaf.kind is LeafKind.LEASE:
                    seen[(leaf.miner_hotkey, p.period)] += leaf.amount_uusd
    for burn in inputs.card_burns:
        if min(burn.rao, burn.uusd, burn.revenue_uusd) < 0 or burn.first_period > burn.last_period:
            raise ScoringInputError(f"malformed card burn for {burn.miner_hotkey}")
        shown = sum(amount for (hotkey, period), amount in seen.items()
                    if hotkey == burn.miner_hotkey and burn.first_period <= period <= burn.last_period)
        if burn.revenue_uusd < shown:
            raise ScoringInputError(f"card burn for {burn.miner_hotkey} counts less revenue than its periods show")
    _require_unique(((r.lease_id, r.adj_seq) for r in inputs.refunds), "refund")
    if any(r.amount_uusd > 0 for r in inputs.refunds):
        raise ScoringInputError("refunds carry a non-positive amount")


def _check_uids(inputs: ScoringInputs) -> None:
    """``hotkey_uids`` agrees with the devices and maps every uid to one hotkey."""
    _require_unique(inputs.hotkey_uids.values(), "registered uid")
    hotkey_of = {uid: hotkey for hotkey, uid in inputs.hotkey_uids.items()}
    for d in inputs.devices:
        registered = inputs.hotkey_uids.get(d.miner_hotkey, d.uid), hotkey_of.get(d.uid, d.miner_hotkey)
        if registered != (d.uid, d.miner_hotkey):
            raise ScoringInputError(f"hotkey {d.miner_hotkey} has another uid among the registered hotkeys")


def validate_inputs(inputs: ScoringInputs) -> None:
    """Raise :class:`ScoringInputError` if the inputs contradict themselves."""
    if inputs.miner_emission_rao < 0:
        raise ScoringInputError("miner emission must be >= 0")
    if inputs.current_attest_period < 0:
        raise ScoringInputError("attestation period must be >= 0")
    if inputs.tao_usd_uusd is not None and inputs.tao_usd_uusd < 0:
        raise ScoringInputError("TAO/USD must be >= 0")
    _check_identities(inputs.devices)
    _check_uids(inputs)
    _require_unique((j.lease_id for j in inputs.hidden_jobs), "hidden-job lease_id")
    _require_unique((p.nonce for p in inputs.probes), "probe nonce")
    _require_unique((b.rail.value for b in inputs.burns), "burn rail")
    for burn in inputs.burns:
        if burn.rail is Rail.CARD:
            raise ScoringInputError("card burns name the miner they were made for: pass them as card_burns")
        if burn.rao < 0 or burn.uusd < 0:
            raise ScoringInputError(f"negative burn on rail {burn.rail.value}")
    _check_periods(inputs.periods)
    _check_periods(inputs.card_periods)
    _check_card(inputs)
