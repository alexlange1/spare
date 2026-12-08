"""Attestation certificate chain verification (docs/ARCHITECTURE.md §6 rules 1, 2 and 4).

A chain is DER certificates, **leaf first**, root last. Checks:

* length 2..8, every certificate parses, every key that signs (certificates 1 onwards) is one Google's attestation
  CAs use (EC P-256 or P-384, RSA up to 4096 bits with e = 65537; anything else is refused before any signature is
  checked, so a crafted chain cannot buy milliseconds of RSA per check), each certificate is directly issued by the
  next (issuer name + signature, ``verify_directly_issued_by``) and the root is self-issued;
* the root is pinned by SPKI SHA-256 (:class:`~spare.attestation.roots.TrustAnchors`);
* the KeyDescription extension (``...2.1.17``) is on the leaf and only there; the RKP provisioning-info
  extension (``...2.1.30``), if present, is on certificate 1 only;
* expiry, evaluated "as of" an explicit time and only when the :class:`ExpiryPolicy` says so: ``RKP_ONLY``
  (used for ``K_ser``) rejects every non-leaf certificate of RKP chains (and of unrecognised chains) that expired
  before ``as_of`` and ignores expiry for factory chains, as Google advises; ``IGNORE`` (used for ``K_id``)
  never looks at the clock, so every validator reaches the same verdict. A certificate issued after ``as_of``
  is fine: ``K_ser`` is created after its anchor block anyway (its challenge commits to the anchor hash), so an
  RKP key provisioned later in the period is legitimate. The leaf's dates are set by the device and are never
  checked.

Chain kinds are read by position from the root, because only the certificates Google issues are beyond a key
holder's reach (:func:`chain_kind`): an RKP chain is exactly Google's RKP shape, and the batch key of a factory
(keybox) chain is the certificate two below the root (:attr:`ChainReport.factory_batch`). A factory chain longer
than Google's is reported under ``factory_layers`` (shadow by default).

:func:`verify_chain` is total: ``cryptography`` parses names, keys and dates lazily, so :func:`_load` reads every
field the checks use while loading, and anything that still fails maps to a fatal ``CHAIN`` violation.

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
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from ..protocol.common import MAX_CERT_BYTES
from .policy import Rule, Violation
from .record import KeyDescription, ProvisioningInfo, RecordError, parse_key_description, parse_provisioning_info
from .roots import TrustAnchors, spki_der, spki_sha256

logger = logging.getLogger(__name__)

OID_KEY_DESCRIPTION = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")
OID_PROVISIONING_INFO = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.30")
MIN_CHAIN_LENGTH = 2
MAX_CHAIN_LENGTH = 8
RKP_CHAIN_LENGTH = 5  # leaf, attestation key (O=TEE|StrongBox), Droid CA3, Droid CA2, root
FACTORY_CHAIN_LENGTH = 4  # leaf, batch key, Google's factory intermediate, root
ISSUER_CURVES = (ec.SECP256R1, ec.SECP384R1)
MAX_ISSUER_RSA_BITS = 4096
ISSUER_RSA_EXPONENT = 65537


class ChainKind(str, Enum):  # noqa: UP042 - keeps str() and format() of the members unchanged
    RKP = "rkp"  # exactly leaf <- O=TEE|StrongBox <- Droid CA3 <- Droid CA2 <- root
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
    leaf_spki_der: bytes | None = None  # SubjectPublicKeyInfo of ``certs[0]``, read while loading

    @property
    def cert_serials(self) -> tuple[str, ...]:
        """X.509 serial numbers in status-list form (lower-case hex, no leading zeros), leaf first."""
        return tuple(format(cert.serial_number, "x") for cert in self.certs)

    @property
    def factory_batch(self) -> str | None:
        """For a factory (keybox) chain, the SPKI SHA-256 of the batch attestation key many phones share, and the key
        a leaked keybox signs with: the certificate two below the root (``leaf <- batch <- intermediate <- root``),
        or the one below the root of a 3-certificate chain. Google issues it, so certificates a keybox holder adds
        below it never change it. None for other chains."""
        if self.kind is not ChainKind.FACTORY:
            return None
        return spki_sha256(self.certs[-3] if len(self.certs) >= FACTORY_CHAIN_LENGTH else self.certs[1])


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


def _google_ca(cert: x509.Certificate, common_name: str) -> bool:
    return (_attribute(cert.subject, NameOID.COMMON_NAME) == common_name
            and _attribute(cert.subject, NameOID.ORGANIZATION_NAME) == "Google LLC")


def chain_kind(certs: Sequence[x509.Certificate]) -> ChainKind:
    """RKP only for Google's RKP shape, anchored at the root: exactly ``leaf <- O=TEE|StrongBox <- Droid CA3 <-
    Droid CA2 <- root``. Whoever holds a key can issue any name below it, so a ``Droid CA2`` further down proves
    nothing. Otherwise factory if an intermediate has a SERIALNUMBER RDN."""
    if (len(certs) == RKP_CHAIN_LENGTH and _google_ca(certs[-2], "Droid CA2") and _google_ca(certs[-3], "Droid CA3")
            and _attribute(certs[1].subject, NameOID.ORGANIZATION_NAME) in ("TEE", "StrongBox")):
        return ChainKind.RKP
    if any(_attribute(cert.subject, NameOID.SERIAL_NUMBER) is not None for cert in certs[1:-1]):
        return ChainKind.FACTORY
    return ChainKind.OTHER


def _issuer_key_problem(cert: x509.Certificate) -> str | None:
    """Why the key of a certificate that signs another one is not an attestation CA key, or None."""
    key = cert.public_key()
    if isinstance(key, ec.EllipticCurvePublicKey):
        return None if isinstance(key.curve, ISSUER_CURVES) else f"has an EC {key.curve.name} key"
    if isinstance(key, rsa.RSAPublicKey):
        if key.key_size > MAX_ISSUER_RSA_BITS or key.public_numbers().e != ISSUER_RSA_EXPONENT:
            return "has an RSA key attestation CAs never use"
        return None
    return f"has a {type(key).__name__} key"


def _load(chain_der: Sequence[bytes]) -> tuple[list[x509.Certificate], bytes | None, list[Violation]]:
    """Parse every certificate and read every field the checks use (key, names, serial, dates), so a malformed
    certificate is one fatal violation here rather than an exception in a later check, and refuse issuer keys no
    attestation CA uses before any signature is checked. Returns the certificates and the leaf's
    SubjectPublicKeyInfo."""
    if not MIN_CHAIN_LENGTH <= len(chain_der) <= MAX_CHAIN_LENGTH:
        return [], None, [Violation(Rule.CHAIN, f"chain length {len(chain_der)} outside 2..8", fatal=True)]
    certs: list[x509.Certificate] = []
    spkis: list[bytes] = []
    for index, der_bytes in enumerate(chain_der):
        if len(der_bytes) > MAX_CERT_BYTES:
            return [], None, [Violation(Rule.CHAIN, f"cert {index} larger than {MAX_CERT_BYTES} bytes", fatal=True)]
        try:
            cert = x509.load_der_x509_certificate(bytes(der_bytes))
        except Exception:  # ValueError, InvalidVersion, ...: attacker bytes must never raise
            return [], None, [Violation(Rule.CHAIN, f"cert {index} is not a DER X.509 certificate", fatal=True)]
        try:
            spkis.append(spki_der(cert))
            _ = (cert.serial_number, cert.subject, cert.issuer, cert.not_valid_after_utc)
            problem = _issuer_key_problem(cert) if index else None  # the leaf's key signs no certificate
        except Exception as exc:  # an unsupported key, a malformed name or date
            return [], None, [Violation(Rule.CHAIN, f"cert {index} is malformed ({type(exc).__name__})", fatal=True)]
        if problem is not None:
            return [], None, [Violation(Rule.CHAIN, f"cert {index} {problem}", fatal=True)]
        certs.append(cert)
    return certs, spkis[0], []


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
    """Non-leaf certificates expired before ``as_of`` (RKP_ONLY, not for factory chains). A certificate issued after
    ``as_of`` is accepted (see the module docstring)."""
    if expiry is ExpiryPolicy.IGNORE or kind is ChainKind.FACTORY or as_of is None:
        return []
    return [Violation(Rule.EXPIRY, f"cert {index} expired")
            for index, cert in enumerate(certs[1:], start=1) if cert.not_valid_after_utc < as_of]


def _extension_oids(cert: x509.Certificate, index: int) -> tuple[set[x509.ObjectIdentifier], list[Violation]]:
    try:
        return {ext.oid for ext in cert.extensions}, []
    except Exception:  # ValueError, DuplicateExtension, ...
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
    ``RKP_ONLY`` (a ValueError otherwise: that is a caller bug, not bad input).
    """
    if expiry is ExpiryPolicy.RKP_ONLY and (as_of is None or as_of.tzinfo is None):
        raise ValueError("expiry checks need a timezone-aware as_of time")
    certs, leaf_spki, violations = _load(chain_der)
    if not certs:
        return ChainReport((), ChainKind.OTHER, None, tuple(violations), None, None, None)
    try:
        root_label = anchors.label_for(certs[-1])
        if root_label is None:
            violations.append(Violation(Rule.ROOT, "root is not a pinned attestation root"))
        kind = chain_kind(certs)
        if kind is ChainKind.FACTORY and len(certs) > FACTORY_CHAIN_LENGTH:
            violations.append(Violation(Rule.FACTORY_LAYERS, f"factory chain of {len(certs)} certificates"))
        violations.extend(_check_signatures(certs))
        violations.extend(_check_validity(certs, kind, expiry, as_of))
        kd, provisioning, extension_problems = _check_extensions(certs)
        violations.extend(extension_problems)
        rkp_level = _attribute(certs[1].subject, NameOID.ORGANIZATION_NAME) if kind is ChainKind.RKP else None
    except Exception as exc:  # a check tripped over input _load let through: reject the chain, never crash
        logger.warning("attestation chain check failed: %s", type(exc).__name__, exc_info=True)
        failed = Violation(Rule.CHAIN, f"chain could not be checked ({type(exc).__name__})", fatal=True)
        return ChainReport((), ChainKind.OTHER, None, (failed,), None, None, None)
    if violations:
        logger.debug("attestation chain problems: %s", "; ".join(v.detail for v in violations))
    return ChainReport(tuple(certs), kind, root_label, tuple(violations), kd, provisioning, rkp_level, leaf_spki)
