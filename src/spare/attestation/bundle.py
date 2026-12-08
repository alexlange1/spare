"""Verification of a phone's identity chain, its per-period attestation bundle and liveness-nonce answers.

* :func:`verify_identity_chain` — ``K_id``. Expiry is ignored and nothing depends on a clock or a status list,
  so the verdict is identical on every validator and can be cached per ``(chain_fingerprint, miner_hotkey)``.
* :func:`verify_bundle` — one :class:`~spare.protocol.attest.AttestationBundle`: the identity verdict plus
  anchor checks, ``K_ser`` (verified as of the anchor block's timestamp), the serial challenge, revocation of
  every certificate in both chains, the ``K_id`` bundle signature and the device-property match
  (docs/ARCHITECTURE.md §6 and D5/D6).
* :func:`verify_nonce_signature` — a ``K_id`` answer to a validator's liveness nonce.
* :func:`proves_ownership` — whether an identity verdict proves that its announcer holds a ``device_pub``.

Signatures are ECDSA P-256 with SHA-256 (DER encoded), verified with ``cryptography`` directly. Every malformed
input maps to a rejection: neither verifier raises for bad input.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ..config import Settings
from ..protocol.attest import (
    AttestationBundle,
    anchor_block,
    bundle_preimage,
    device_id_from_attestation,
    device_pub_from_spki,
    enroll_challenge,
    nonce_preimage,
    serial_challenge,
)
from ..protocol.common import b64d, slugify
from ..protocol.devices import DeviceSpec, SecurityLevel
from ..protocol.status import DeviceVerdict, RejectReason
from . import policy as checks
from .chain import ChainKind, ChainReport, ExpiryPolicy, chain_fingerprint, verify_chain
from .policy import PolicyConfig, Rule, Violation, evaluate
from .record import KeyDescription, protocol_security_level
from .roots import SIM_ROOT_LABEL, TrustAnchors
from .simca import SIM_AGENT_SIGNING_DIGEST
from .status import StatusList

logger = logging.getLogger(__name__)

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
# Android major version -> API level (Android 12L reports osVersion 120100 and API 32).
_SDK_BY_RELEASE = {(12, 0): 31, (12, 1): 32, (13, 0): 33, (14, 0): 34, (15, 0): 35, (16, 0): 36, (17, 0): 37}


class VerifierConfigError(ValueError):
    """Invalid verifier configuration (e.g. a malformed agent signing digest)."""


def parse_signing_digests(values: Iterable[str]) -> frozenset[bytes]:
    """Agent signing-certificate SHA-256 digests from hex strings (``:`` separators allowed)."""
    digests = set()
    for value in values:
        text = value.strip().lower().replace(":", "")
        if not _HEX64.match(text):
            raise VerifierConfigError("agent signing digests must be SHA-256 values in hex")
        digests.add(bytes.fromhex(text))
    return frozenset(digests)


@dataclass(frozen=True)
class VerifierConfig:
    """Everything the verifier needs besides the bundle and the chain reads."""

    anchors: TrustAnchors
    policy: PolicyConfig
    allowed_signing_digests: frozenset[bytes]
    attest_period_blocks: int
    status_list_max_age: timedelta

    @classmethod
    def from_settings(cls, settings: Settings, anchors: TrustAnchors) -> VerifierConfig:
        """Config from settings. The sim agent digest is allowed only when ``anchors`` include the sim root
        (which :meth:`TrustAnchors.from_settings` admits only on dev chains)."""
        digests = set(parse_signing_digests(settings.agent_signing_digests))
        if anchors.includes_sim_root:
            digests.add(SIM_AGENT_SIGNING_DIGEST)
        timing = settings.timing
        return cls(anchors=anchors, policy=PolicyConfig.from_settings(settings),
                   allowed_signing_digests=frozenset(digests), attest_period_blocks=timing.attest_period_blocks,
                   status_list_max_age=timedelta(seconds=timing.status_list_max_age_s))


@dataclass(frozen=True)
class AnchorBlock:
    """The validator's own finalized read of the bundle's anchor block."""

    number: int
    block_hash: str  # 64 hex, ``0x`` prefix tolerated
    timestamp: datetime  # block timestamp, timezone aware


@dataclass(frozen=True)
class AttestedFacts:
    """Device facts taken from the verified records (never from the host's claims)."""

    manufacturer: str | None
    brand: str | None
    model: str | None
    model_slug: str | None
    os_version: int | None
    android_release: str | None
    sdk_int: int | None
    os_patch_level: int | None
    security_level: SecurityLevel | None
    identity_rkp: bool
    serial_rkp: bool


@dataclass(frozen=True)
class IdentityVerdict:
    """Cacheable verdict on a ``K_id`` chain. ``findings`` are the raw violations before the policy modes."""

    ok: bool
    reasons: tuple[RejectReason, ...]
    shadow_reasons: tuple[RejectReason, ...]
    findings: tuple[Violation, ...]
    chain_fingerprint: str
    miner_hotkey: str
    identity_spki_der: bytes | None
    device_pub: str | None
    kind: ChainKind
    root_label: str | None
    cert_serials: tuple[str, ...]
    manufacturer: str | None
    brand: str | None
    model: str | None
    security_level: SecurityLevel | None
    flags: tuple[str, ...]
    factory_batch: str | None = None  # SPKI SHA-256 of the batch key of a factory chain (see ChainReport)


@dataclass(frozen=True)
class BundleVerdict:
    """Verdict on one attestation bundle. ``device_id`` (private, for dedupe) is set only when ``ok``: facts from
    a rejected bundle are not trustworthy enough to dedupe on."""

    ok: bool
    reasons: tuple[RejectReason, ...]
    shadow_reasons: tuple[RejectReason, ...]
    violations: tuple[Violation, ...]
    device_pub: str
    miner_hotkey: str
    attest_period: int
    device_id: str | None
    identity_spki_der: bytes | None
    facts: AttestedFacts
    cert_serials: tuple[str, ...]  # X.509 serials of both chains (status-list keys), for later re-checks
    flags: tuple[str, ...]
    factory_batches: tuple[str, ...] = ()  # batch keys of the factory chains among K_id and K_ser (sorted)

    def to_device_verdict(self) -> DeviceVerdict:
        return DeviceVerdict(device_pub=self.device_pub, ok=self.ok, reasons=list(self.reasons),
                             shadow_reasons=list(self.shadow_reasons))


# ---------------------------------------------------------------------------------------------- helpers


def android_release(os_version: int | None) -> str | None:
    """``MMmmpp`` osVersion to a release string: 170000 -> "17", 120100 -> "12.1"."""
    if os_version is None or os_version <= 0:
        return None
    major, minor = os_version // 10000, (os_version // 100) % 100
    return str(major) if minor == 0 else f"{major}.{minor}"


def sdk_for_os_version(os_version: int | None) -> int | None:
    """API level for a known Android release (None if unknown)."""
    if os_version is None:
        return None
    return _SDK_BY_RELEASE.get((os_version // 10000, (os_version // 100) % 100))


def _record_flags(kd: KeyDescription | None, key: str) -> list[str]:
    if kd is None:
        return []
    flags = []
    if not kd.tags_in_order:
        flags.append(f"{key}:tags_out_of_order")
    rot = kd.root_of_trust
    if rot is not None and not rot.strict_boolean:
        flags.append(f"{key}:non_der_boolean")
    if rot is not None and rot.device_locked and rot.verified_boot_key and not any(rot.verified_boot_key):
        flags.append(f"{key}:zero_verified_boot_key")
    if rot is not None and not rot.verified_boot_key:
        flags.append(f"{key}:empty_verified_boot_key")
    return flags


def _verify_p256(spki_der: bytes, signature: bytes, message: bytes) -> bool:
    try:
        key = serialization.load_der_public_key(spki_der)
    except (ValueError, UnsupportedAlgorithm):
        return False
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        return False
    try:
        key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False
    return True


def _is_p256_spki(spki_der: bytes | None) -> bool:
    if spki_der is None:
        return False
    try:
        key = serialization.load_der_public_key(spki_der)
    except (ValueError, UnsupportedAlgorithm):
        return False
    return isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)


def _decode_chain(chain_b64: Sequence[str]) -> list[bytes]:
    return [b64d(item) for item in chain_b64]


def _common_findings(report: ChainReport, key: str) -> list[Violation]:
    """Security level, root of trust, lost device and unknown tags (shared by K_id and K_ser)."""
    kd = report.key_description
    if kd is None:
        return []
    found = checks.check_security_level(kd, rkp_attested_level=report.rkp_attested_level,
                                        provisioning=report.provisioning_info)
    found += checks.check_root_of_trust(kd, report.provisioning_info)
    found += checks.check_lost_device(report.provisioning_info)
    found += [Violation(v.rule, f"{key}: {v.detail}") for v in checks.check_unknown(kd)]
    return found


def _checker_failed(exc: Exception) -> Violation:
    """The fatal violation for an unexpected exception while checking attacker-supplied input."""
    logger.warning("attestation check failed: %s", type(exc).__name__, exc_info=True)
    return Violation(Rule.CHAIN, f"attestation could not be checked ({type(exc).__name__})", fatal=True)


# ---------------------------------------------------------------------------------------------- K_id


OWNERSHIP_RULES = frozenset({Rule.ROOT, Rule.CHAIN, Rule.CHALLENGE})
"""Findings that never let a chain prove ownership, whatever the policy modes say."""


def proves_ownership(identity: IdentityVerdict, device_pub: str) -> bool:
    """True if ``identity`` proves that its announcer holds ``device_pub``'s ``K_id``: the chain verifies for the
    announcing hotkey (``K_id`` was attested with that hotkey's enrollment challenge, so no other hotkey can present
    a verifying chain for it) and its leaf key is ``device_pub``. Only a proven announcement may claim a
    ``device_pub`` on the gateway hub or a validator's probe link.

    The policy modes do not change this: a fatal finding or one of :data:`OWNERSHIP_RULES` (a chain that does not
    verify up to a pinned root, or was enrolled for another hotkey) proves nothing, also where a dev network relaxed
    those rules."""
    return (identity.ok and identity.device_pub == device_pub
            and not any(f.fatal or f.rule in OWNERSHIP_RULES for f in identity.findings))


def verify_identity_chain(identity_chain: Sequence[bytes], *, miner_hotkey: str,
                          config: VerifierConfig) -> IdentityVerdict:
    """Verify a ``K_id`` chain (DER, leaf first) enrolled for ``miner_hotkey``.

    Checks: chain and root pin (expiry ignored), challenge ``enroll_challenge(miner_hotkey)``, EC P-256 SIGN
    GENERATED, app id ``network.spare.agent`` with an allowed signing digest, hardware security level,
    locked + Verified boot, attested brand/model/manufacturer, unknown tags. No revocation (see
    :func:`verify_bundle`), so the verdict is time independent. Never raises: a chain that cannot be checked is
    rejected with ``BAD_CHAIN``.
    """
    try:
        return _verify_identity_chain(identity_chain, miner_hotkey, config)
    except Exception as exc:
        result = evaluate([_checker_failed(exc)], config.policy)
        return IdentityVerdict(
            ok=False, reasons=result.reasons, shadow_reasons=(), findings=result.violations,
            chain_fingerprint=chain_fingerprint(identity_chain), miner_hotkey=miner_hotkey, identity_spki_der=None,
            device_pub=None, kind=ChainKind.OTHER, root_label=None, cert_serials=(), manufacturer=None, brand=None,
            model=None, security_level=None, flags=())


def _verify_identity_chain(identity_chain: Sequence[bytes], miner_hotkey: str,
                           config: VerifierConfig) -> IdentityVerdict:
    report = verify_chain(identity_chain, config.anchors, expiry=ExpiryPolicy.IGNORE)
    findings = list(report.violations)
    kd = report.key_description
    spki = report.leaf_spki_der
    if kd is not None:
        findings += checks.check_challenge(kd, enroll_challenge(miner_hotkey), key="identity")
        findings += checks.check_identity_key_params(kd)
        if not _is_p256_spki(spki):
            findings.append(Violation(Rule.KEY_PARAMS, "identity certificate key is not EC P-256"))
        findings += checks.check_app_id(kd, config.allowed_signing_digests)
        findings += checks.check_device_properties(kd)
        findings += _common_findings(report, "identity")
    result = evaluate(findings, config.policy)
    level = protocol_security_level(kd.attestation_security_level) if kd else None
    return IdentityVerdict(
        ok=result.ok, reasons=result.reasons, shadow_reasons=result.shadow_reasons, findings=tuple(findings),
        chain_fingerprint=chain_fingerprint(identity_chain), miner_hotkey=miner_hotkey, identity_spki_der=spki,
        device_pub=device_pub_from_spki(spki) if spki is not None else None, kind=report.kind,
        root_label=report.root_label, cert_serials=report.cert_serials,
        manufacturer=kd.id_text("attestation_id_manufacturer") if kd else None,
        brand=kd.id_text("attestation_id_brand") if kd else None,
        model=kd.id_text("attestation_id_model") if kd else None,
        security_level=level, flags=tuple(_record_flags(kd, "identity")), factory_batch=report.factory_batch)


# ---------------------------------------------------------------------------------------------- bundle


def _anchor_findings(bundle: AttestationBundle, anchor: AnchorBlock, current_period: int,
                     attest_period_blocks: int) -> list[Violation]:
    out: list[Violation] = []
    if bundle.anchor_block != anchor_block(bundle.attest_period, attest_period_blocks):
        out.append(Violation(Rule.ANCHOR, "anchor block is not the attestation period's anchor block"))
    if anchor.number != bundle.anchor_block:
        out.append(Violation(Rule.ANCHOR, "anchor read is for another block"))
    if anchor.block_hash.lower().removeprefix("0x") != bundle.anchor_block_hash:
        out.append(Violation(Rule.ANCHOR, "anchor block hash differs from the chain"))
    if bundle.attest_period not in (current_period, current_period - 1):
        out.append(Violation(Rule.FRESHNESS, f"attest period {bundle.attest_period} is not current or previous"))
    return out


def _serial_findings(report: ChainReport, bundle: AttestationBundle, identity: IdentityVerdict,
                     as_of: datetime, policy: PolicyConfig) -> list[Violation]:
    kd = report.key_description
    if kd is None:
        return []
    found: list[Violation] = []
    if identity.identity_spki_der is not None:
        expected = serial_challenge(bundle.anchor_block_hash, bundle.miner_hotkey, identity.identity_spki_der)
        found += checks.check_challenge(kd, expected, key="serial")
    found += checks.check_serial_id_fields(kd)
    found += checks.check_patch_age(kd, as_of, policy.max_patch_age_months)
    found += _common_findings(report, "serial")
    model_pairs = (("manufacturer", identity.manufacturer), ("brand", identity.brand), ("model", identity.model))
    for name, identity_value in model_pairs:
        if identity_value is not None and kd.id_text(f"attestation_id_{name}") != identity_value:
            found.append(Violation(Rule.MODEL_MATCH, f"serial key {name} differs from the identity key"))
    return found


def _spec_findings(spec: DeviceSpec | None, identity: IdentityVerdict) -> list[Violation]:
    if spec is None:
        return []
    out = [Violation(Rule.MODEL_MATCH, f"announced {name} differs from the attested one")
           for name, attested in (("manufacturer", identity.manufacturer), ("brand", identity.brand),
                                  ("model", identity.model))
           if getattr(spec, name) != attested]
    if identity.model is not None and spec.model_slug != slugify(identity.model):
        out.append(Violation(Rule.MODEL_MATCH, "announced model slug differs from slugify(attested model)"))
    return out


def _rkp_findings(facts: AttestedFacts, policy: PolicyConfig) -> list[Violation]:
    """A model that ships with remote key provisioning must present RKP chains for both keys."""
    if facts.model_slug not in policy.rkp_required_models or (facts.identity_rkp and facts.serial_rkp):
        return []
    return [Violation(Rule.RKP_REQUIRED, "this model uses remote key provisioning, but a chain is not an RKP chain")]


def _signature_findings(bundle: AttestationBundle, identity: IdentityVerdict,
                        serial_report: ChainReport) -> list[Violation]:
    if identity.device_pub is not None and identity.device_pub != bundle.device_pub:
        return [Violation(Rule.BUNDLE_SIG, "device_pub does not match the identity key")]
    serial_spki = serial_report.leaf_spki_der
    if identity.identity_spki_der is None or serial_spki is None:
        return []
    try:
        signature = b64d(bundle.identity_sig)
    except ValueError:
        return [Violation(Rule.BUNDLE_SIG, "bundle signature is not base64")]
    preimage = bundle_preimage(bundle.anchor_block_hash, bundle.miner_hotkey, serial_spki)
    if not _verify_p256(identity.identity_spki_der, signature, preimage):
        return [Violation(Rule.BUNDLE_SIG, "bundle signature by the identity key does not verify")]
    return []


def _revocation_findings(serials: Sequence[str], status_list: StatusList, *, new_admission: bool,
                         max_age: timedelta, now: datetime) -> list[Violation]:
    out: list[Violation] = []
    hits = status_list.revoked_among(serials)
    if hits:
        out.append(Violation(Rule.REVOCATION, f"{len(hits)} chain certificate(s) on Google's status list"))
    if new_admission and status_list.is_stale(max_age, now):
        out.append(Violation(Rule.STATUS_LIST, "status list too old to admit new devices"))
    return out


def _facts(identity: IdentityVerdict, serial_kd: KeyDescription | None, serial_report: ChainReport) -> AttestedFacts:
    os_version = serial_kd.authorization("os_version") if serial_kd else None
    patch = serial_kd.authorization("os_patch_level") if serial_kd else None
    return AttestedFacts(
        manufacturer=identity.manufacturer, brand=identity.brand, model=identity.model,
        model_slug=slugify(identity.model) if identity.model else None,
        os_version=os_version, android_release=android_release(os_version), sdk_int=sdk_for_os_version(os_version),
        os_patch_level=patch, security_level=identity.security_level,
        identity_rkp=identity.kind is ChainKind.RKP, serial_rkp=serial_report.kind is ChainKind.RKP)


_NO_FACTS = AttestedFacts(manufacturer=None, brand=None, model=None, model_slug=None, os_version=None,
                          android_release=None, sdk_int=None, os_patch_level=None, security_level=None,
                          identity_rkp=False, serial_rkp=False)


def verify_bundle(bundle: AttestationBundle, *, config: VerifierConfig, anchor: AnchorBlock,
                  current_attest_period: int, status_list: StatusList, now: datetime | None = None,
                  identity: IdentityVerdict | None = None, announced_spec: DeviceSpec | None = None,
                  new_admission: bool = True) -> BundleVerdict:
    """Verify one attestation bundle.

    ``anchor`` is the caller's own finalized read of block ``bundle.anchor_block``; ``K_ser`` validity is
    evaluated as of ``anchor.timestamp``. ``identity`` may be a cached :class:`IdentityVerdict`; it is used
    only if it matches this bundle's identity chain and miner hotkey. ``now`` (default: the current time) only
    decides status-list staleness, which blocks ``new_admission`` s. Never raises for bad input (a bundle that
    cannot be checked is rejected with ``BAD_CHAIN``); a naive ``anchor.timestamp`` is a caller bug (ValueError).
    """
    if anchor.timestamp.tzinfo is None:
        raise ValueError("anchor.timestamp must be timezone aware")
    now = now or datetime.now(UTC)
    try:
        return _verify_bundle(bundle, config, anchor, current_attest_period, status_list, now, identity,
                              announced_spec, new_admission)
    except Exception as exc:
        result = evaluate([_checker_failed(exc)], config.policy)
        return BundleVerdict(
            ok=False, reasons=result.reasons, shadow_reasons=(), violations=result.violations,
            device_pub=bundle.device_pub, miner_hotkey=bundle.miner_hotkey, attest_period=bundle.attest_period,
            device_id=None, identity_spki_der=None, facts=_NO_FACTS, cert_serials=(), flags=())


def _verify_bundle(bundle: AttestationBundle, config: VerifierConfig, anchor: AnchorBlock, current_attest_period: int,
                   status_list: StatusList, now: datetime, identity: IdentityVerdict | None,
                   announced_spec: DeviceSpec | None, new_admission: bool) -> BundleVerdict:
    identity_der = _decode_chain(bundle.identity_chain)
    serial_der = _decode_chain(bundle.serial_chain)
    if (identity is None or identity.chain_fingerprint != chain_fingerprint(identity_der)
            or identity.miner_hotkey != bundle.miner_hotkey):
        identity = verify_identity_chain(identity_der, miner_hotkey=bundle.miner_hotkey, config=config)
    serial_report = verify_chain(serial_der, config.anchors, expiry=ExpiryPolicy.RKP_ONLY, as_of=anchor.timestamp)
    serial_kd = serial_report.key_description

    findings = list(identity.findings)
    findings += _anchor_findings(bundle, anchor, current_attest_period, config.attest_period_blocks)
    findings += serial_report.violations
    findings += _serial_findings(serial_report, bundle, identity, anchor.timestamp, config.policy)
    cert_serials = identity.cert_serials + serial_report.cert_serials
    findings += _revocation_findings(cert_serials, status_list, new_admission=new_admission,
                                     max_age=config.status_list_max_age, now=now)
    findings += _signature_findings(bundle, identity, serial_report)
    findings += _spec_findings(announced_spec, identity)
    facts = _facts(identity, serial_kd, serial_report)
    findings += _rkp_findings(facts, config.policy)
    result = evaluate(findings, config.policy)

    serial_text = serial_kd.id_text("attestation_id_serial") if serial_kd else None
    device_id = (device_id_from_attestation(identity.manufacturer, identity.model, serial_text)
                 if result.ok and identity.manufacturer and identity.model and serial_text else None)
    flags = list(identity.flags) + _record_flags(serial_kd, "serial")
    if identity.root_label == SIM_ROOT_LABEL or serial_report.root_label == SIM_ROOT_LABEL:
        flags.append("sim_root")
    batches = {b for b in (identity.factory_batch, serial_report.factory_batch) if b is not None}
    verdict = BundleVerdict(
        ok=result.ok, reasons=result.reasons, shadow_reasons=result.shadow_reasons, violations=result.violations,
        device_pub=bundle.device_pub, miner_hotkey=bundle.miner_hotkey, attest_period=bundle.attest_period,
        device_id=device_id, identity_spki_der=identity.identity_spki_der, facts=facts, cert_serials=cert_serials,
        flags=tuple(flags), factory_batches=tuple(sorted(batches)))
    logger.info("attestation bundle device_pub=%s period=%d ok=%s reasons=%s shadow=%s", bundle.device_pub,
                bundle.attest_period, verdict.ok, [r.value for r in verdict.reasons],
                [r.value for r in verdict.shadow_reasons])
    return verdict


# ---------------------------------------------------------------------------------------------- nonces


def verify_nonce_signature(identity_spki_der: bytes, nonce_hex: str, validator_hotkey: str, device_pub: str,
                           signature: bytes) -> bool:
    """True if ``signature`` is ``K_id``'s ECDSA-P256-SHA256 signature over ``nonce_preimage`` and
    ``device_pub`` is the pseudonym of ``identity_spki_der``."""
    if not _HEX64.match(nonce_hex) or device_pub_from_spki(identity_spki_der) != device_pub:
        return False
    return _verify_p256(identity_spki_der, signature, nonce_preimage(nonce_hex, validator_hotkey, device_pub))
