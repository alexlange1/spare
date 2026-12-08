"""Public read-only status documents and shared verdict codes.

Floats appear only here (display values); they never enter signed or hashed objects.
"""

from __future__ import annotations

from enum import Enum

from pydantic import Field

from .common import SS58, Hex64, WireModel


class RejectReason(str, Enum):
    UNTRUSTED_ROOT = "untrusted_root"
    BAD_CHAIN = "bad_chain"
    REVOKED = "revoked"
    STATUS_LIST_STALE = "status_list_stale"
    NOT_LOCKED = "not_locked"
    NOT_VERIFIED_BOOT = "not_verified_boot"
    CHALLENGE = "challenge"
    SECURITY_LEVEL = "security_level"
    PATCH_AGE = "patch_age"
    KEY_PARAMS = "key_params"
    APP_ID = "app_id"
    ID_FIELDS = "id_fields"
    MODEL_MISMATCH = "model_mismatch"
    BUNDLE_SIG = "bundle_sig"
    STALE_BUNDLE = "stale_bundle"
    ANCHOR = "anchor"
    DUPLICATE = "duplicate"
    KID_CONFLICT = "kid_conflict"
    RECEIPT_SIG = "receipt_sig"
    RECEIPT_SEQ = "receipt_seq"
    RECEIPT_TIME = "receipt_time"
    RECEIPT_BINDING = "receipt_binding"
    RECEIPT_ROOT = "receipt_root"
    RECEIPT_BILLED = "receipt_billed"
    OWNER_HOTKEY = "owner_hotkey"
    OVERLAP = "overlap"
    UNKNOWN_TAG = "unknown_tag"
    RKP_REQUIRED = "rkp_required"  # a factory (keybox) chain on a model that ships with remote key provisioning
    FACTORY_FANOUT = "factory_fanout"  # one factory batch key behind too many devices (validator, shadow only)


class PeriodVerdict(str, Enum):
    GOOD = "good"
    MISSING_COMMIT = "missing_commit"
    LATE_COMMIT = "late_commit"
    HASH_MISMATCH = "hash_mismatch"
    FORKED = "forked"
    UNCHAINED = "unchained"
    BAD_SIG = "bad_sig"
    BAD_LEAF = "bad_leaf"
    BAD_HEADER = "bad_header"
    FILE_UNAVAILABLE = "file_unavailable"
    UNKNOWN = "unknown"  # the validator could not read the chain blocks its commitment may be in: excluded, no blame


class ProbeOutcome(str, Enum):
    OK = "ok"
    BAD_SIG = "bad_sig"
    TIMEOUT = "timeout"
    UNKNOWN = "unknown"  # neither path reachable: excluded from passed and total


class DeviceVerdict(WireModel):
    device_pub: Hex64
    ok: bool
    reasons: list[RejectReason] = Field(default_factory=list)
    shadow_reasons: list[RejectReason] = Field(default_factory=list)


class DayMinutes(WireModel):
    day: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    minutes: int = Field(ge=0)


class LedgerHead(WireModel):
    period: int
    header_hash: Hex64
    committed: bool
    committed_block: int | None = None


class NetworkStats(WireModel):
    """``GET /v1/network/stats`` on the gateway. Supply and usage only, no scores."""

    generated_ms: int
    netuid: int
    phones_online: int = Field(ge=0)
    phones_leased: int = Field(ge=0)
    miners_online: int = Field(ge=0)
    countries: dict[str, int] = Field(default_factory=dict)
    models: dict[str, int] = Field(default_factory=dict)
    leases_24h: int = Field(ge=0)
    minutes_24h: int = Field(ge=0)
    minutes_by_day: list[DayMinutes] = Field(default_factory=list)
    price_uusd_per_min: int
    ledger_head: LedgerHead | None = None


class MinerScore(WireModel):
    uid: int
    hotkey: SS58
    verified_devices: int = Field(ge=0)
    duplicate_devices: int = Field(ge=0)
    rejected_devices: int = Field(ge=0)
    devices: list[DeviceVerdict] = Field(default_factory=list)
    reliability: float = Field(ge=0, le=1)
    tests_passed: int = Field(ge=0)
    tests_total: int = Field(ge=0)
    probes_ok: int = Field(ge=0)
    probes_total: int = Field(ge=0)
    uptime: float = Field(ge=0, le=1)
    gated: bool = Field(description="true if usage pay is blocked by the reliability gate")
    usage_uusd: int
    usage_alloc_rao: int = Field(ge=0)
    availability_frac: float = Field(ge=0, le=1)
    weight: float = Field(ge=0, le=1)
    burn_scales: dict[str, float] = Field(
        default_factory=dict,
        description="per rail the miner earned on, the share of its revenue verified as bought back and burned "
                    "(s; card: the burns naming its hotkey for the periods of its card leaves)")
    usage_debt_uusd: int = Field(
        default=0, ge=0, description="the refunds charged to it in the window (each refund of the debt lookback "
                                     "charges a seventh of itself to the hotkey that earned its lease, and what that "
                                     "hotkey's weight cannot absorb to whoever holds its phone now), deducted from "
                                     "its weight")


class FactoryBatch(WireModel):
    """A factory (keybox) attestation batch key behind verified bundles in the scoring history. A leaked keybox
    signs any number of phones, so a batch key behind many phones of one miner, or under several miners, is
    flagged (shadow reason ``factory_fanout``; nothing is enforced yet)."""

    batch: Hex64 = Field(description="SHA-256 of the batch key's SubjectPublicKeyInfo (no device identifier)")
    device_ids: int = Field(ge=0, description="distinct phones behind it")
    hotkeys: int = Field(ge=0, description="distinct miner hotkeys behind it")
    flagged: bool


class ValidatorStatus(WireModel):
    """``GET /v1/status`` on a validator."""

    generated_ms: int
    version: str
    profile: str
    validator_hotkey: SS58
    netuid: int
    block: int
    chain_cursor: int
    last_weights_block: int | None = None
    last_scored_period: int | None = None
    window_start_period: int | None = None
    window_end_period: int | None = None
    gateway_reachable: bool
    gateway_fraud: bool
    periods: dict[int, PeriodVerdict] = Field(default_factory=dict)
    buybacks_rao: int = Field(ge=0)
    emission_rao: int = Field(ge=0)
    u_eff: float = Field(ge=0, le=1)
    miners: list[MinerScore] = Field(default_factory=list)
    factory_batches: list[FactoryBatch] = Field(default_factory=list, description="flagged first, at most 100")
    ignored_adjustments: dict[str, int] = Field(
        default_factory=dict,
        description="card adjustment (refund) leaves of the debt lookback not counted, by reason: no_lease (no card "
                    "lease leaf of a GOOD period at its ref_period), lease_mismatch (another miner hotkey or device), "
                    "exceeds_lease (more refunded than the lease's amount)")
    unrecovered_refunds: int = Field(
        default=0, ge=0, description="refunds of the debt lookback nobody can be charged for: no scored phone is "
                                     "theirs and their miner hotkey holds no uid")
    unrecovered_refunds_uusd: int = Field(default=0, ge=0, description="the amount of those refunds")
