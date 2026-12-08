"""The attestation admission policy (docs/ARCHITECTURE.md §6).

Every check produces :class:`Violation` objects naming a :class:`Rule`. Each rule maps to one
:class:`~spare.protocol.status.RejectReason` and runs in one of three modes, configured per rule name in
``Settings.attestation_policy``:

* ``enforce`` — a violation rejects the device (``reasons``);
* ``shadow`` — a violation is reported (``shadow_reasons``) but does not reject;
* ``off`` — the rule is ignored.

Defaults: every rule enforces, except ``unknown_tag``, ``rkp_required`` and ``factory_layers`` which start in
shadow. The core rules (``root``, ``chain``, ``bundle_sig``, and ``challenge``, which binds ``K_id`` to one miner
hotkey and so decides who owns a ``device_pub``) can only be relaxed on dev networks, and a *fatal* violation (input
that cannot be parsed at all) always rejects whatever the mode.

``rkp_required``: a phone whose attested model is in ``PolicyConfig.rkp_required_models`` (models that ship with
remote key provisioning) must present RKP chains for both keys. A factory (keybox) chain on such a model is what a
leaked keybox produces: whoever holds one can sign any attestation.

``factory_layers``: a factory chain longer than Google's (leaf, batch key, Google's intermediate, root). Only the
holder of a batch key can put certificates below it, for example one per phone to vary what sits under the leaf.

This module also holds the record-level checks (security level, root of trust, key parameters, app id, ID
fields, patch age, provisioning info). They are pure functions of parsed records and an explicit time.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from types import MappingProxyType

from ..config import Settings
from ..protocol.agent import AGENT_PACKAGE
from ..protocol.status import RejectReason
from .record import (
    Algorithm,
    EcCurve,
    KeyDescription,
    KeyOrigin,
    KeyPurpose,
    KmSecurityLevel,
    ProvisioningInfo,
    RecordError,
    VerifiedBootState,
    parse_attestation_application_id,
)

logger = logging.getLogger(__name__)

DEFAULT_MAX_PATCH_AGE_MONTHS = 24


class PolicyConfigError(ValueError):
    """Raised for an invalid ``attestation_policy`` setting."""


class Mode(StrEnum):
    ENFORCE = "enforce"
    SHADOW = "shadow"
    OFF = "off"


class Rule(StrEnum):
    """Policy rules. The value is the key used in ``Settings.attestation_policy``."""

    ROOT = "root"
    CHAIN = "chain"
    EXPIRY = "expiry"
    REVOCATION = "revocation"
    LOST_DEVICE = "lost_device"
    STATUS_LIST = "status_list"
    UNKNOWN_TAG = "unknown_tag"
    SECURITY_LEVEL = "security_level"
    LOCKED = "locked"
    VERIFIED_BOOT = "verified_boot"
    CHALLENGE = "challenge"
    KEY_PARAMS = "key_params"
    APP_ID = "app_id"
    ID_FIELDS = "id_fields"
    PATCH_AGE = "patch_age"
    MODEL_MATCH = "model_match"
    BUNDLE_SIG = "bundle_sig"
    ANCHOR = "anchor"
    FRESHNESS = "freshness"
    RKP_REQUIRED = "rkp_required"
    FACTORY_LAYERS = "factory_layers"


RULE_REASON: Mapping[Rule, RejectReason] = MappingProxyType({
    Rule.ROOT: RejectReason.UNTRUSTED_ROOT,
    Rule.CHAIN: RejectReason.BAD_CHAIN,
    Rule.EXPIRY: RejectReason.BAD_CHAIN,
    Rule.REVOCATION: RejectReason.REVOKED,
    Rule.LOST_DEVICE: RejectReason.REVOKED,
    Rule.STATUS_LIST: RejectReason.STATUS_LIST_STALE,
    Rule.UNKNOWN_TAG: RejectReason.UNKNOWN_TAG,
    Rule.SECURITY_LEVEL: RejectReason.SECURITY_LEVEL,
    Rule.LOCKED: RejectReason.NOT_LOCKED,
    Rule.VERIFIED_BOOT: RejectReason.NOT_VERIFIED_BOOT,
    Rule.CHALLENGE: RejectReason.CHALLENGE,
    Rule.KEY_PARAMS: RejectReason.KEY_PARAMS,
    Rule.APP_ID: RejectReason.APP_ID,
    Rule.ID_FIELDS: RejectReason.ID_FIELDS,
    Rule.PATCH_AGE: RejectReason.PATCH_AGE,
    Rule.MODEL_MATCH: RejectReason.MODEL_MISMATCH,
    Rule.BUNDLE_SIG: RejectReason.BUNDLE_SIG,
    Rule.ANCHOR: RejectReason.ANCHOR,
    Rule.FRESHNESS: RejectReason.STALE_BUNDLE,
    Rule.RKP_REQUIRED: RejectReason.RKP_REQUIRED,
    Rule.FACTORY_LAYERS: RejectReason.FACTORY_FANOUT,  # a keybox signal like the fan-out of one batch key
})

CORE_RULES = frozenset({Rule.ROOT, Rule.CHAIN, Rule.CHALLENGE, Rule.BUNDLE_SIG})
SHADOW_BY_DEFAULT = frozenset({Rule.UNKNOWN_TAG, Rule.RKP_REQUIRED, Rule.FACTORY_LAYERS})
DEFAULT_MODES: Mapping[Rule, Mode] = MappingProxyType(
    {rule: (Mode.SHADOW if rule in SHADOW_BY_DEFAULT else Mode.ENFORCE) for rule in Rule})


@dataclass(frozen=True)
class Violation:
    """One failed check. ``detail`` is for logs: it never contains serial numbers or other device IDs."""

    rule: Rule
    detail: str
    fatal: bool = False

    @property
    def reason(self) -> RejectReason:
        return RULE_REASON[self.rule]


@dataclass(frozen=True)
class PolicyResult:
    ok: bool
    reasons: tuple[RejectReason, ...]
    shadow_reasons: tuple[RejectReason, ...]
    violations: tuple[Violation, ...]


@dataclass(frozen=True)
class PolicyConfig:
    """Mode per rule plus the policy parameters (``rkp_required_models``: attested model slugs)."""

    modes: Mapping[Rule, Mode] = field(default_factory=lambda: DEFAULT_MODES)
    max_patch_age_months: int = DEFAULT_MAX_PATCH_AGE_MONTHS
    rkp_required_models: frozenset[str] = frozenset()

    @classmethod
    def from_mapping(cls, raw: Mapping[str, str], *, dev_network: bool,
                     max_patch_age_months: int = DEFAULT_MAX_PATCH_AGE_MONTHS,
                     rkp_required_models: Iterable[str] = ()) -> PolicyConfig:
        """Parse ``{rule_name: mode}``. Unknown rule names or modes are errors (a typo must not disable a rule)."""
        modes = dict(DEFAULT_MODES)
        for name, value in raw.items():
            try:
                rule = Rule(name.strip().lower())
            except ValueError as exc:
                raise PolicyConfigError(f"unknown attestation policy rule {name!r}") from exc
            try:
                mode = Mode(value.strip().lower())
            except ValueError as exc:
                raise PolicyConfigError(f"attestation policy rule {name!r}: unknown mode {value!r}") from exc
            if rule in CORE_RULES and mode is not Mode.ENFORCE and not dev_network:
                raise PolicyConfigError(f"rule {rule.value!r} can only be relaxed on mock/local networks")
            modes[rule] = mode
        if max_patch_age_months < 1:
            raise PolicyConfigError("max_patch_age_months must be >= 1")
        return cls(MappingProxyType(modes), max_patch_age_months, frozenset(rkp_required_models))

    @classmethod
    def from_settings(cls, settings: Settings) -> PolicyConfig:
        """Policy from ``Settings.attestation_policy``, ``attestation_max_patch_age_months`` and
        ``attestation_rkp_required_models``."""
        return cls.from_mapping(settings.attestation_policy, dev_network=settings.is_dev_network,
                                max_patch_age_months=settings.attestation_max_patch_age_months,
                                rkp_required_models=settings.attestation_rkp_required_models)

    def mode(self, rule: Rule) -> Mode:
        return self.modes.get(rule, DEFAULT_MODES[rule])


def _dedupe(reasons: Iterable[RejectReason]) -> tuple[RejectReason, ...]:
    return tuple(dict.fromkeys(reasons))


def evaluate(violations: Iterable[Violation], config: PolicyConfig) -> PolicyResult:
    """Split violations into enforced and shadow reasons according to ``config``."""
    kept: list[Violation] = []
    enforced: list[RejectReason] = []
    shadow: list[RejectReason] = []
    for violation in violations:
        mode = Mode.ENFORCE if violation.fatal else config.mode(violation.rule)
        if mode is Mode.OFF:
            continue
        kept.append(violation)
        (enforced if mode is Mode.ENFORCE else shadow).append(violation.reason)
    reasons = _dedupe(enforced)
    shadow_only = tuple(r for r in _dedupe(shadow) if r not in reasons)
    return PolicyResult(ok=not reasons, reasons=reasons, shadow_reasons=shadow_only, violations=tuple(kept))


# ---------------------------------------------------------------------------------------------- record checks

_HW_LEVELS = (KmSecurityLevel.TRUSTED_ENVIRONMENT, KmSecurityLevel.STRONG_BOX)
_RKP_LEVEL_NAMES = {KmSecurityLevel.TRUSTED_ENVIRONMENT: "TEE", KmSecurityLevel.STRONG_BOX: "StrongBox"}
_PROVISIONING_LEVEL_NAMES = {KmSecurityLevel.TRUSTED_ENVIRONMENT: "TEE", KmSecurityLevel.STRONG_BOX: "STRONG_BOX"}
_BAD_VB_STATES = frozenset({"yellow", "orange", "red"})


def check_security_level(kd: KeyDescription, *, rkp_attested_level: str | None,
                         provisioning: ProvisioningInfo | None) -> list[Violation]:
    """TEE or StrongBox, equal for attestation and KeyMint, and equal to the RKP certificate's ``O=``."""
    out: list[Violation] = []
    if kd.attestation_security_level != kd.keymint_security_level:
        out.append(Violation(Rule.SECURITY_LEVEL, "attestation and KeyMint security levels differ"))
    if kd.attestation_security_level not in _HW_LEVELS:
        out.append(Violation(Rule.SECURITY_LEVEL, f"security level {kd.attestation_security_level} is not hardware"))
        return out
    level = KmSecurityLevel(kd.attestation_security_level)
    if rkp_attested_level is not None and rkp_attested_level != _RKP_LEVEL_NAMES[level]:
        out.append(Violation(Rule.SECURITY_LEVEL, "RKP attestation certificate names another security level"))
    entity = provisioning.validated_attested_entity if provisioning else None
    if entity is not None and entity != _PROVISIONING_LEVEL_NAMES[level]:
        out.append(Violation(Rule.SECURITY_LEVEL, "provisioning info names another attested entity"))
    return out


def check_root_of_trust(kd: KeyDescription, provisioning: ProvisioningInfo | None) -> list[Violation]:
    """Hardware RootOfTrust with deviceLocked and verifiedBootState == Verified (and RKP vb_state green)."""
    rot = kd.root_of_trust
    if rot is None:
        return [Violation(Rule.LOCKED, "no hardware-enforced RootOfTrust"),
                Violation(Rule.VERIFIED_BOOT, "no hardware-enforced RootOfTrust")]
    out: list[Violation] = []
    if not rot.device_locked:
        out.append(Violation(Rule.LOCKED, "bootloader unlocked"))
    if rot.state is not VerifiedBootState.VERIFIED:
        out.append(Violation(Rule.VERIFIED_BOOT, f"verifiedBootState {rot.verified_boot_state}"))
    vb_state = provisioning.vb_state if provisioning else None
    if vb_state is not None and vb_state.lower() in _BAD_VB_STATES:
        out.append(Violation(Rule.VERIFIED_BOOT, f"provisioning vb_state {vb_state}"))
    return out


def check_lost_device(provisioning: ProvisioningInfo | None) -> list[Violation]:
    if provisioning is not None and provisioning.is_lost_device:
        return [Violation(Rule.LOST_DEVICE, "provisioning info reports a lost device")]
    return []


def check_challenge(kd: KeyDescription, expected: bytes, *, key: str) -> list[Violation]:
    if kd.challenge != expected:
        return [Violation(Rule.CHALLENGE, f"{key} attestation challenge mismatch")]
    return []


def check_identity_key_params(kd: KeyDescription) -> list[Violation]:
    """K_id: EC P-256, purpose includes SIGN, origin GENERATED (all hardware enforced)."""
    hw = kd.hardware_enforced
    out: list[Violation] = []
    if hw.algorithm != Algorithm.EC or hw.ec_curve != EcCurve.P_256:
        out.append(Violation(Rule.KEY_PARAMS, "identity key is not EC P-256"))
    if hw.purpose is None or KeyPurpose.SIGN not in hw.purpose:
        out.append(Violation(Rule.KEY_PARAMS, "identity key lacks PURPOSE_SIGN"))
    if hw.origin != KeyOrigin.GENERATED:
        out.append(Violation(Rule.KEY_PARAMS, "identity key was not generated on the device"))
    return out


def check_app_id(kd: KeyDescription, allowed_digests: frozenset[bytes]) -> list[Violation]:
    """K_id: attestationApplicationId names the Spare agent signed with an allowed certificate digest."""
    raw = kd.authorization("attestation_application_id")
    if raw is None:
        return [Violation(Rule.APP_ID, "no attestationApplicationId")]
    try:
        app_id = parse_attestation_application_id(raw)
    except RecordError as exc:
        return [Violation(Rule.APP_ID, f"unparseable attestationApplicationId: {exc}")]
    out: list[Violation] = []
    if app_id.package_names != frozenset({AGENT_PACKAGE}):
        out.append(Violation(Rule.APP_ID, "key does not belong to the Spare agent package alone"))
    if not app_id.signature_digests or not app_id.signature_digests <= allowed_digests:
        out.append(Violation(Rule.APP_ID, "agent signing certificate digest is not allowed"))
    return out


def check_device_properties(kd: KeyDescription) -> list[Violation]:
    """K_id: brand, model and manufacturer attested (device-properties attestation)."""
    missing = [name for name in ("brand", "model", "manufacturer") if not kd.id_text(f"attestation_id_{name}")]
    if missing:
        return [Violation(Rule.ID_FIELDS, f"identity key lacks attested {', '.join(missing)}")]
    return []


def check_serial_id_fields(kd: KeyDescription) -> list[Violation]:
    """K_ser: serial, model, manufacturer (and brand) present; IMEI, second IMEI and MEID absent."""
    out: list[Violation] = []
    missing = [name for name in ("serial", "brand", "model", "manufacturer")
               if not kd.id_text(f"attestation_id_{name}")]
    if missing:
        out.append(Violation(Rule.ID_FIELDS, f"serial key lacks attested {', '.join(missing)}"))
    hw = kd.hardware_enforced
    phone_ids = (hw.attestation_id_imei, hw.attestation_id_second_imei, hw.attestation_id_meid)
    if any(value is not None for value in phone_ids):
        out.append(Violation(Rule.ID_FIELDS, "serial key attests IMEI/MEID, which Spare never requests"))
    return out


def patch_age_months(patch_level: int, as_of: datetime) -> int | None:
    """Whole months from a ``YYYYMM`` patch level to ``as_of`` (None if the value is not a valid month)."""
    year, month = divmod(patch_level, 100)
    if not (2000 <= year <= 2999 and 1 <= month <= 12):
        return None
    return (as_of.year * 12 + as_of.month) - (year * 12 + month)


def check_patch_age(kd: KeyDescription, as_of: datetime, max_months: int) -> list[Violation]:
    """``osPatchLevel`` (hardware first) no older than ``max_months`` as of ``as_of``."""
    level = kd.authorization("os_patch_level")
    if level is None:
        return [Violation(Rule.PATCH_AGE, "no osPatchLevel")]
    age = patch_age_months(level, as_of)
    if age is None:
        return [Violation(Rule.PATCH_AGE, f"invalid osPatchLevel {level}")]
    if age > max_months:
        return [Violation(Rule.PATCH_AGE, f"osPatchLevel {level} is {age} months old")]
    return []


def check_unknown(kd: KeyDescription) -> list[Violation]:
    """Unknown attestationVersion or AuthorizationList tags (kept, flagged for review)."""
    out: list[Violation] = []
    if not kd.known_version:
        out.append(Violation(Rule.UNKNOWN_TAG, f"unknown attestationVersion {kd.attestation_version}"))
    if kd.unknown_tags:
        out.append(Violation(Rule.UNKNOWN_TAG, f"unknown tags {list(kd.unknown_tags)}"))
    return out
