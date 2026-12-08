"""Attestation certificate chain verification (docs/ARCHITECTURE.md §6 rules 1, 2 and 4).

A chain is DER certificates, **leaf first**, root last. Checks:

* length 2..8, every certificate parses, each one is directly issued by the next (issuer name + signature,
  ``verify_directly_issued_by``) and the root is self-issued;
* the root is pinned by SPKI SHA-256 (:class:`~spare.attestation.roots.TrustAnchors`);
* the KeyDescription extension (``...2.1.17``) is on the leaf and only there; the RKP provisioning-info
  extension (``...2.1.30``), if present, is on certificate 1 only;
* validity windows, evaluated "as of" an explicit time and only when the :class:`ExpiryPolicy` says so:
  ``RKP_ONLY`` (used for ``K_ser``) enforces both bounds for every non-leaf certificate of RKP chains (and of
  unrecognised chains) and ignores them for factory chains, as Google advises; ``IGNORE`` (used for ``K_id``)
  never looks at the clock, so every validator reaches the same verdict. The leaf's dates are set by the
  device and are never checked.

``cryptography.x509.verification.PolicyBuilder`` is deliberately not used: it applies the WebPKI profile,
which attestation chains violate by design.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.x509.oid import NameOID

from .policy import Rule, Violation
from .record import KeyDescription, ProvisioningInfo, RecordError, parse_key_description, parse_provisioning_info
from .roots import TrustAnchors, spki_der

logger = logging.getLogger(__name__)

OID_KEY_DESCRIPTION = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")
OID_PROVISIONING_INFO = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.30")
MIN_CHAIN_LENGTH = 2
MAX_CHAIN_LENGTH = 8
MAX_CERT_BYTES = 16 * 1024


class ChainKind(str, Enum):  # noqa: UP042 - keeps str() and format() of the members unchanged
    RKP = "rkp"  # leaf <- O=TEE|StrongBox <- Droid CA3 <- Droid CA2 <- root
    FACTORY = "factory"  # keybox: intermediates carry a SERIALNUMBER RDN
    OTHER = "other"


class ExpiryPolicy(str, Enum):  # noqa: UP042 - keeps str() and format() of the members unchanged
    IGNORE = "ignore"
    RKP_ONLY = "rkp_only"


@dataclass(frozen=True)
class ChainReport:
    """Result of :func:`verify_chain`. ``certs`` is empty when the chain could not be parsed at all."""

    certs: tuple[x509.Certificate, ...]
    kind: ChainKind
    root_label: str | None
    violations: tuple[Violation, ...]
    key_description: KeyDescription | None
    provisioning_info: ProvisioningInfo | None
    rkp_attested_level: str | None  # ``O=`` of the RKP attestation certificate ("TEE" / "StrongBox")

    @property
    def leaf_spki_der(self) -> bytes | None:
        return spki_der(self.certs[0]) if self.certs else None

    @property
    def cert_serials(self) -> tuple[str, ...]:
        """X.509 serial numbers in status-list form (lower-case hex, no leading zeros), leaf first."""
        return tuple(format(cert.serial_number, "x") for cert in self.certs)


def chain_fingerprint(chain_der: Sequence[bytes]) -> str:
    """SHA-256 over the length-prefixed DER certificates (a cache key for chain verdicts)."""
    digest = hashlib.sha256(b"spare/chain/v1")
    for cert in chain_der:
        digest.update(len(cert).to_bytes(4, "big"))
        digest.update(cert)
    return digest.hexdigest()


def _attribute(name: x509.Name, oid: x509.ObjectIdentifier) -> str | None:
    values = name.get_attributes_for_oid(oid)
    if not values:
        return None
    value = values[0].value
    return value if isinstance(value, str) else value.decode("utf-8", errors="replace")


def chain_kind(certs: Sequence[x509.Certificate]) -> ChainKind:
    """RKP if an intermediate is ``CN=Droid CA2, O=Google LLC``; factory if one has a SERIALNUMBER RDN."""
    intermediates = certs[1:-1]
    for cert in intermediates:
        if (_attribute(cert.subject, NameOID.COMMON_NAME) == "Droid CA2"
                and _attribute(cert.subject, NameOID.ORGANIZATION_NAME) == "Google LLC"):
            return ChainKind.RKP
    if any(_attribute(cert.subject, NameOID.SERIAL_NUMBER) is not None for cert in intermediates):
        return ChainKind.FACTORY
    return ChainKind.OTHER


def _load(chain_der: Sequence[bytes]) -> tuple[list[x509.Certificate], list[Violation]]:
    if not MIN_CHAIN_LENGTH <= len(chain_der) <= MAX_CHAIN_LENGTH:
        return [], [Violation(Rule.CHAIN, f"chain length {len(chain_der)} outside 2..8", fatal=True)]
    certs: list[x509.Certificate] = []
    for index, der_bytes in enumerate(chain_der):
        if len(der_bytes) > MAX_CERT_BYTES:
            return [], [Violation(Rule.CHAIN, f"cert {index} larger than {MAX_CERT_BYTES} bytes", fatal=True)]
        try:
            certs.append(x509.load_der_x509_certificate(bytes(der_bytes)))
        except ValueError:
            return [], [Violation(Rule.CHAIN, f"cert {index} is not a DER X.509 certificate", fatal=True)]
    return certs, []


def _check_signatures(certs: Sequence[x509.Certificate]) -> list[Violation]:
    out: list[Violation] = []
    for index, cert in enumerate(certs):
        issuer = certs[index + 1] if index + 1 < len(certs) else cert
        try:
            cert.verify_directly_issued_by(issuer)
        except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm):
            what = "is not self-issued" if issuer is cert else f"is not issued by cert {index + 1}"
            out.append(Violation(Rule.CHAIN, f"cert {index} {what}"))
    return out


def _check_validity(certs: Sequence[x509.Certificate], kind: ChainKind, expiry: ExpiryPolicy,
                    as_of: datetime | None) -> list[Violation]:
    if expiry is ExpiryPolicy.IGNORE:
        return []
    if as_of is None or as_of.tzinfo is None:
        raise ValueError("expiry checks need a timezone-aware as_of time")
    if kind is ChainKind.FACTORY:
        return []
    out: list[Violation] = []
    for index, cert in enumerate(certs[1:], start=1):
        if cert.not_valid_before_utc > as_of:
            out.append(Violation(Rule.EXPIRY, f"cert {index} not yet valid"))
        if cert.not_valid_after_utc < as_of:
            out.append(Violation(Rule.EXPIRY, f"cert {index} expired"))
    return out


def _extension_oids(cert: x509.Certificate, index: int) -> tuple[set[x509.ObjectIdentifier], list[Violation]]:
    try:
        return {ext.oid for ext in cert.extensions}, []
    except (ValueError, x509.DuplicateExtension):
        return set(), [Violation(Rule.CHAIN, f"cert {index} has malformed or duplicate extensions")]


def _raw_extension(cert: x509.Certificate, oid: x509.ObjectIdentifier) -> bytes:
    value = cert.extensions.get_extension_for_oid(oid).value
    if not isinstance(value, x509.UnrecognizedExtension):
        raise RecordError(f"extension {oid.dotted_string} has an unexpected type")
    return value.value


def _check_extensions(certs: Sequence[x509.Certificate]) -> tuple[
        KeyDescription | None, ProvisioningInfo | None, list[Violation]]:
    out: list[Violation] = []
    leaf_has_kd = False
    provisioning: ProvisioningInfo | None = None
    for index, cert in enumerate(certs):
        oids, problems = _extension_oids(cert, index)
        out.extend(problems)
        if OID_KEY_DESCRIPTION in oids:
            if index == 0:
                leaf_has_kd = True
            else:
                out.append(Violation(Rule.CHAIN, f"attestation extension on non-leaf cert {index}"))
        if OID_PROVISIONING_INFO in oids:
            if index != 1:
                out.append(Violation(Rule.CHAIN, f"provisioning-info extension on cert {index}"))
            else:
                try:
                    provisioning = parse_provisioning_info(_raw_extension(cert, OID_PROVISIONING_INFO))
                except RecordError as exc:
                    out.append(Violation(Rule.CHAIN, f"bad provisioning info: {exc}"))
    if not leaf_has_kd:
        out.append(Violation(Rule.CHAIN, "leaf has no attestation extension", fatal=True))
        return None, provisioning, out
    try:
        kd = parse_key_description(_raw_extension(certs[0], OID_KEY_DESCRIPTION))
    except RecordError as exc:
        out.append(Violation(Rule.CHAIN, f"bad KeyDescription: {exc}", fatal=True))
        return None, provisioning, out
    return kd, provisioning, out


def verify_chain(chain_der: Sequence[bytes], anchors: TrustAnchors, *, expiry: ExpiryPolicy,
                 as_of: datetime | None = None) -> ChainReport:
    """Verify one attestation chain (leaf first) and parse its records.

    Never raises for bad input: every problem is a :class:`~spare.attestation.policy.Violation` in the report
    (fatal when nothing further can be checked). ``as_of`` must be timezone aware when ``expiry`` is
    ``RKP_ONLY``.
    """
    certs, violations = _load(chain_der)
    if not certs:
        return ChainReport((), ChainKind.OTHER, None, tuple(violations), None, None, None)
    root_label = anchors.label_for(certs[-1])
    if root_label is None:
        violations.append(Violation(Rule.ROOT, "root is not a pinned attestation root"))
    kind = chain_kind(certs)
    violations.extend(_check_signatures(certs))
    violations.extend(_check_validity(certs, kind, expiry, as_of))
    kd, provisioning, extension_problems = _check_extensions(certs)
    violations.extend(extension_problems)
    rkp_level = _attribute(certs[1].subject, NameOID.ORGANIZATION_NAME) if kind is ChainKind.RKP else None
    if violations:
        logger.debug("attestation chain problems: %s", "; ".join(v.detail for v in violations))
    return ChainReport(tuple(certs), kind, root_label, tuple(violations), kd, provisioning, rkp_level)
