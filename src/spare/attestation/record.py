"""Typed parsing of the Android attestation records.

* ``KeyDescription`` (extension OID ``1.3.6.1.4.1.11129.2.1.17`` on the leaf) for attestationVersion
  1, 2, 3, 4 (Keymaster) and 100, 200, 300, 400, 500 (KeyMint). The record is parsed by position (exactly 8
  fields); AuthorizationList entries are ``[tag] EXPLICIT`` values in any order. Unknown tags are kept as raw
  bytes and flagged, never rejected (every KeyMint release adds tags), and an unknown attestationVersion is
  parsed with the same shape and flagged.
* ``AttestationApplicationId`` (the DER inside AuthorizationList tag 709).
* ``ProvisioningInfo`` (extension OID ``1.3.6.1.4.1.11129.2.1.30`` on the RKP attestation certificate, a
  CBOR map) for the documented keys 1, 4, 6, 7 and 8.

Everything here is pure parsing; the admission policy lives in :mod:`spare.attestation.policy`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from types import MappingProxyType
from typing import Any

from ..protocol.devices import SecurityLevel
from . import cbor, der
from .der import DerError, Tlv

KNOWN_ATTESTATION_VERSIONS = frozenset({1, 2, 3, 4, 100, 200, 300, 400, 500})
MAX_CERTS_ISSUED = 2**31 - 1


class RecordError(ValueError):
    """The attestation record is malformed (bad DER/CBOR, wrong shape or wrong value type)."""


class KmSecurityLevel(IntEnum):
    SOFTWARE = 0
    TRUSTED_ENVIRONMENT = 1
    STRONG_BOX = 2


class VerifiedBootState(IntEnum):
    VERIFIED = 0
    SELF_SIGNED = 1
    UNVERIFIED = 2
    FAILED = 3


class KeyPurpose(IntEnum):
    ENCRYPT = 0
    DECRYPT = 1
    SIGN = 2
    VERIFY = 3
    WRAP_KEY = 5
    AGREE_KEY = 6
    ATTEST_KEY = 7


class Algorithm(IntEnum):
    RSA = 1
    EC = 3
    ML_DSA = 4
    AES = 32
    TRIPLE_DES = 33
    HMAC = 128


class EcCurve(IntEnum):
    P_224 = 0
    P_256 = 1
    P_384 = 2
    P_521 = 3
    CURVE_25519 = 4


class KeyOrigin(IntEnum):
    GENERATED = 0
    DERIVED = 1
    IMPORTED = 2
    RESERVED = 3
    SECURELY_IMPORTED = 4


_PROTOCOL_LEVEL = {
    KmSecurityLevel.SOFTWARE: SecurityLevel.SOFTWARE,
    KmSecurityLevel.TRUSTED_ENVIRONMENT: SecurityLevel.TEE,
    KmSecurityLevel.STRONG_BOX: SecurityLevel.STRONGBOX,
}


def protocol_security_level(level: int) -> SecurityLevel | None:
    """Map a KeyMint SecurityLevel value to the wire enum (None for values outside 0..2)."""
    try:
        return _PROTOCOL_LEVEL[KmSecurityLevel(level)]
    except ValueError:
        return None


class _Kind(Enum):
    INT = "int"
    INT_SET = "int_set"
    NULL = "null"
    BYTES = "bytes"
    ROOT_OF_TRUST = "root_of_trust"


@dataclass(frozen=True)
class RootOfTrust:
    """RootOfTrust: 3 fields in attestationVersion 1 and 2, 4 fields (with verifiedBootHash) since 3."""

    verified_boot_key: bytes
    device_locked: bool
    verified_boot_state: int
    verified_boot_hash: bytes | None
    strict_boolean: bool = True  # False when deviceLocked used a non-DER TRUE (tolerated, flagged)

    @property
    def state(self) -> VerifiedBootState | None:
        try:
            return VerifiedBootState(self.verified_boot_state)
        except ValueError:
            return None


@dataclass(frozen=True)
class AuthorizationList:
    """One AuthorizationList (softwareEnforced or hardwareEnforced). Absent tags are None / empty / False."""

    purpose: frozenset[int] | None = None
    algorithm: int | None = None
    key_size: int | None = None
    block_mode: frozenset[int] | None = None
    digest: frozenset[int] | None = None
    padding: frozenset[int] | None = None
    caller_nonce: bool = False
    min_mac_length: int | None = None
    ec_curve: int | None = None
    ml_dsa_variant: int | None = None
    rsa_public_exponent: int | None = None
    mgf_digest: frozenset[int] | None = None
    rollback_resistance: bool = False
    early_boot_only: bool = False
    active_date_time: int | None = None
    origination_expire_date_time: int | None = None
    usage_expire_date_time: int | None = None
    usage_count_limit: int | None = None
    no_auth_required: bool = False
    user_auth_type: int | None = None
    auth_timeout: int | None = None
    allow_while_on_body: bool = False
    trusted_user_presence_required: bool = False
    trusted_confirmation_required: bool = False
    unlocked_device_required: bool = False
    all_applications: bool = False
    application_id: bytes | None = None
    creation_date_time: int | None = None
    origin: int | None = None
    rollback_resistant: bool = False
    root_of_trust: RootOfTrust | None = None
    os_version: int | None = None
    os_patch_level: int | None = None
    attestation_application_id: bytes | None = None
    attestation_id_brand: bytes | None = None
    attestation_id_device: bytes | None = None
    attestation_id_product: bytes | None = None
    attestation_id_serial: bytes | None = None
    attestation_id_imei: bytes | None = None
    attestation_id_meid: bytes | None = None
    attestation_id_manufacturer: bytes | None = None
    attestation_id_model: bytes | None = None
    vendor_patch_level: int | None = None
    boot_patch_level: int | None = None
    device_unique_attestation: bool = False
    attestation_id_second_imei: bytes | None = None
    module_hash: bytes | None = None
    unknown_tags: Mapping[int, bytes] = field(default_factory=lambda: MappingProxyType({}))
    tags_in_order: bool = True


# Tag number -> (AuthorizationList attribute, value kind). Source: KeyMint Tag.aidl and the attestation
# schema on source.android.com (8 Dec 2026), including Keymaster-era tags 600/601 and 703.
AUTHORIZATION_TAGS: Mapping[int, tuple[str, _Kind]] = MappingProxyType({
    1: ("purpose", _Kind.INT_SET),
    2: ("algorithm", _Kind.INT),
    3: ("key_size", _Kind.INT),
    4: ("block_mode", _Kind.INT_SET),
    5: ("digest", _Kind.INT_SET),
    6: ("padding", _Kind.INT_SET),
    7: ("caller_nonce", _Kind.NULL),
    8: ("min_mac_length", _Kind.INT),
    10: ("ec_curve", _Kind.INT),
    11: ("ml_dsa_variant", _Kind.INT),
    200: ("rsa_public_exponent", _Kind.INT),
    203: ("mgf_digest", _Kind.INT_SET),
    303: ("rollback_resistance", _Kind.NULL),
    305: ("early_boot_only", _Kind.NULL),
    400: ("active_date_time", _Kind.INT),
    401: ("origination_expire_date_time", _Kind.INT),
    402: ("usage_expire_date_time", _Kind.INT),
    405: ("usage_count_limit", _Kind.INT),
    503: ("no_auth_required", _Kind.NULL),
    504: ("user_auth_type", _Kind.INT),
    505: ("auth_timeout", _Kind.INT),
    506: ("allow_while_on_body", _Kind.NULL),
    507: ("trusted_user_presence_required", _Kind.NULL),
    508: ("trusted_confirmation_required", _Kind.NULL),
    509: ("unlocked_device_required", _Kind.NULL),
    600: ("all_applications", _Kind.NULL),
    601: ("application_id", _Kind.BYTES),
    701: ("creation_date_time", _Kind.INT),
    702: ("origin", _Kind.INT),
    703: ("rollback_resistant", _Kind.NULL),
    704: ("root_of_trust", _Kind.ROOT_OF_TRUST),
    705: ("os_version", _Kind.INT),
    706: ("os_patch_level", _Kind.INT),
    709: ("attestation_application_id", _Kind.BYTES),
    710: ("attestation_id_brand", _Kind.BYTES),
    711: ("attestation_id_device", _Kind.BYTES),
    712: ("attestation_id_product", _Kind.BYTES),
    713: ("attestation_id_serial", _Kind.BYTES),
    714: ("attestation_id_imei", _Kind.BYTES),
    715: ("attestation_id_meid", _Kind.BYTES),
    716: ("attestation_id_manufacturer", _Kind.BYTES),
    717: ("attestation_id_model", _Kind.BYTES),
    718: ("vendor_patch_level", _Kind.INT),
    719: ("boot_patch_level", _Kind.INT),
    720: ("device_unique_attestation", _Kind.NULL),
    723: ("attestation_id_second_imei", _Kind.BYTES),
    724: ("module_hash", _Kind.BYTES),
})

TAG_BY_ATTRIBUTE: Mapping[str, int] = MappingProxyType({name: tag for tag, (name, _) in AUTHORIZATION_TAGS.items()})


@dataclass(frozen=True)
class KeyDescription:
    """The attestation record of one key."""

    attestation_version: int
    attestation_security_level: int
    keymint_version: int
    keymint_security_level: int
    challenge: bytes
    unique_id: bytes
    software_enforced: AuthorizationList
    hardware_enforced: AuthorizationList

    @property
    def known_version(self) -> bool:
        return self.attestation_version in KNOWN_ATTESTATION_VERSIONS

    @property
    def unknown_tags(self) -> tuple[int, ...]:
        """Sorted unknown tag numbers from both lists."""
        return tuple(sorted(set(self.software_enforced.unknown_tags) | set(self.hardware_enforced.unknown_tags)))

    @property
    def tags_in_order(self) -> bool:
        return self.software_enforced.tags_in_order and self.hardware_enforced.tags_in_order

    @property
    def root_of_trust(self) -> RootOfTrust | None:
        """RootOfTrust is only meaningful when hardware enforced."""
        return self.hardware_enforced.root_of_trust

    def authorization(self, attribute: str) -> Any:
        """The hardware-enforced value of ``attribute``, falling back to the software-enforced one."""
        if attribute not in TAG_BY_ATTRIBUTE:
            raise KeyError(attribute)
        hw = getattr(self.hardware_enforced, attribute)
        if hw not in (None, False):
            return hw
        return getattr(self.software_enforced, attribute)

    def id_text(self, attribute: str) -> str | None:
        """An ``attestation_id_*`` value decoded as text (hardware enforced only), or None if absent."""
        if not attribute.startswith("attestation_id_"):
            raise KeyError(attribute)
        raw = getattr(self.hardware_enforced, attribute)
        return None if raw is None else raw.decode("utf-8", errors="replace")


@dataclass(frozen=True)
class PackageInfo:
    name: str
    version: int


@dataclass(frozen=True)
class AttestationApplicationId:
    packages: tuple[PackageInfo, ...]
    signature_digests: frozenset[bytes]

    @property
    def package_names(self) -> frozenset[str]:
        return frozenset(p.name for p in self.packages)


@dataclass(frozen=True)
class ProvisioningInfo:
    """RKP provisioning info (CBOR map). Unknown keys (2, 3, 5 on Pixels: undocumented) are only listed."""

    certs_issued: int | None = None
    validated_attested_entity: str | None = None
    is_lost_device: bool | None = None
    system_patch_level: int | None = None
    vb_state: str | None = None
    other_keys: frozenset[Any] = frozenset()


# ---------------------------------------------------------------------------------------------- parsing


def _parse_root_of_trust(element: Tlv) -> RootOfTrust:
    items = der.as_sequence(element)
    if len(items) not in (3, 4):
        raise RecordError(f"RootOfTrust has {len(items)} fields, expected 3 or 4")
    locked, strict = der.as_bool(items[1])
    return RootOfTrust(
        verified_boot_key=der.as_octets(items[0]),
        device_locked=locked,
        verified_boot_state=der.as_int(items[2]),
        verified_boot_hash=der.as_octets(items[3]) if len(items) == 4 else None,
        strict_boolean=strict,
    )


def _decode_value(kind: _Kind, inner: Tlv) -> Any:
    if kind is _Kind.INT:
        return der.as_int(inner)
    if kind is _Kind.INT_SET:
        return der.as_int_set(inner)
    if kind is _Kind.NULL:
        der.as_null(inner)
        return True
    if kind is _Kind.BYTES:
        return der.as_octets(inner)
    return _parse_root_of_trust(inner)


def _parse_authorization_list(element: Tlv) -> AuthorizationList:
    values: dict[str, Any] = {}
    unknown: dict[int, bytes] = {}
    seen: set[int] = set()
    in_order = True
    last = -1
    for entry in der.as_sequence(element):
        if entry.tag_class != der.TagClass.CONTEXT:
            raise RecordError("AuthorizationList entry is not context tagged")
        if entry.tag in seen:
            raise RecordError(f"AuthorizationList repeats tag {entry.tag}")
        seen.add(entry.tag)
        if entry.tag <= last:
            in_order = False
        last = entry.tag
        inner = der.explicit_inner(entry)
        spec = AUTHORIZATION_TAGS.get(entry.tag)
        if spec is None:
            unknown[entry.tag] = inner.raw
            continue
        name, kind = spec
        values[name] = _decode_value(kind, inner)
    return AuthorizationList(**values, unknown_tags=MappingProxyType(unknown), tags_in_order=in_order)


def parse_key_description(data: bytes) -> KeyDescription:
    """Parse the DER ``KeyDescription`` (the raw extension value of OID ...2.1.17)."""
    try:
        items = der.as_sequence(der.parse(data))
        if len(items) != 8:
            raise RecordError(f"KeyDescription has {len(items)} fields, expected 8")
        return KeyDescription(
            attestation_version=der.as_int(items[0]),
            attestation_security_level=der.as_int(items[1]),
            keymint_version=der.as_int(items[2]),
            keymint_security_level=der.as_int(items[3]),
            challenge=der.as_octets(items[4]),
            unique_id=der.as_octets(items[5]),
            software_enforced=_parse_authorization_list(items[6]),
            hardware_enforced=_parse_authorization_list(items[7]),
        )
    except DerError as exc:
        raise RecordError(f"KeyDescription: {exc}") from exc


def parse_attestation_application_id(data: bytes) -> AttestationApplicationId:
    """Parse ``AttestationApplicationId ::= SEQUENCE { SET OF PackageInfo, SET OF OCTET STRING }``."""
    try:
        items = der.as_sequence(der.parse(data))
        if len(items) != 2:
            raise RecordError(f"AttestationApplicationId has {len(items)} fields, expected 2")
        packages = []
        for record in der.as_set(items[0]):
            pair = der.as_sequence(record)
            if len(pair) != 2:
                raise RecordError("PackageInfo must have 2 fields")
            packages.append(PackageInfo(der.as_octets(pair[0]).decode("utf-8", errors="replace"), der.as_int(pair[1])))
        digests = frozenset(der.as_octets(d) for d in der.as_set(items[1]))
        return AttestationApplicationId(tuple(packages), digests)
    except DerError as exc:
        raise RecordError(f"AttestationApplicationId: {exc}") from exc


_PROVISIONING_FIELDS: Mapping[int, tuple[str, type]] = MappingProxyType({
    1: ("certs_issued", int),
    4: ("validated_attested_entity", str),
    6: ("is_lost_device", bool),
    7: ("system_patch_level", int),
    8: ("vb_state", str),
})


def parse_provisioning_info(data: bytes) -> ProvisioningInfo:
    """Parse the CBOR provisioning-info map. Wrong types and out-of-range certs_issued are errors."""
    try:
        decoded = cbor.decode(data)
    except cbor.CborError as exc:
        raise RecordError(f"provisioning info: {exc}") from exc
    if not isinstance(decoded, dict):
        raise RecordError("provisioning info must be a CBOR map")
    values: dict[str, Any] = {}
    for key, (name, expected) in _PROVISIONING_FIELDS.items():
        if key not in decoded:
            continue
        value = decoded[key]
        type_ok = isinstance(value, bool) if expected is bool else (
            isinstance(value, expected) and not isinstance(value, bool))
        if not type_ok:
            raise RecordError(f"provisioning info key {key} must be {expected.__name__}")
        values[name] = value
    certs = values.get("certs_issued")
    if certs is not None and not 0 <= certs <= MAX_CERTS_ISSUED:
        raise RecordError("provisioning info certs_issued out of range")
    other = frozenset(k for k in decoded if k not in _PROVISIONING_FIELDS)
    return ProvisioningInfo(**values, other_keys=other)

