"""Prototype Android key attestation verifier (research only, Spare).

Dependencies: cryptography>=42 only. Tolerant DER reader written by hand because
real devices emit AuthorizationList tags out of order and non-DER booleans, which
strict schema decoders (pyasn1 with asn1Spec, asn1crypto) reject.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

OID_KEY_DESCRIPTION = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")
OID_PROVISIONING_INFO = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.30")

# SHA-256 of the DER SubjectPublicKeyInfo of each Google root (checked 8 Dec 2026
# against https://android.googleapis.com/attestation/root).
GOOGLE_ROOT_SPKI_SHA256 = {
    # RSA-4096, subject SERIALNUMBER=f92009e853b6b045 (same key in the 2016/2019/2021/2022 certs)
    "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae": "google-rsa-f92009e853b6b045",
    # EC P-384, CN=Key Attestation CA1, O=Google LLC (signs RKP chains since Feb 2026)
    "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec": "google-ec-key-attestation-ca1",
}

SECURITY_LEVEL = {0: "SOFTWARE", 1: "TRUSTED_ENVIRONMENT", 2: "STRONG_BOX"}
VERIFIED_BOOT_STATE = {0: "VERIFIED", 1: "SELF_SIGNED", 2: "UNVERIFIED", 3: "FAILED"}


class AttestationError(Exception):
    def __init__(self, code: str, msg: str = ""):
        super().__init__(f"{code}: {msg}" if msg else code)
        self.code = code


# ---------------------------------------------------------------- DER reader
@dataclasses.dataclass
class TLV:
    cls: int          # 0 universal, 1 application, 2 context, 3 private
    constructed: bool
    tag: int
    value: bytes
    raw: bytes


def read_tlv(buf: bytes, pos: int = 0) -> tuple[TLV, int]:
    start = pos
    if pos >= len(buf):
        raise AttestationError("ASN1", "truncated")
    b0 = buf[pos]; pos += 1
    cls, constructed, tag = b0 >> 6, bool(b0 & 0x20), b0 & 0x1F
    if tag == 0x1F:  # high-tag-number form, e.g. [704] -> bf 85 40
        tag = 0
        while True:
            if pos >= len(buf):
                raise AttestationError("ASN1", "truncated tag")
            b = buf[pos]; pos += 1
            tag = (tag << 7) | (b & 0x7F)
            if not b & 0x80:
                break
            if tag > 0xFFFFFF:
                raise AttestationError("ASN1", "tag too large")
    if pos >= len(buf):
        raise AttestationError("ASN1", "truncated length")
    ln = buf[pos]; pos += 1
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4:
            raise AttestationError("ASN1", "indefinite/oversized length")
        ln = int.from_bytes(buf[pos:pos + n], "big"); pos += n
    end = pos + ln
    if end > len(buf):
        raise AttestationError("ASN1", "length overflow")
    return TLV(cls, constructed, tag, buf[pos:end], buf[start:end]), end


def children(t: TLV) -> list[TLV]:
    out, pos = [], 0
    while pos < len(t.value):
        c, pos = read_tlv(t.value, pos)
        out.append(c)
        if len(out) > 512:
            raise AttestationError("ASN1", "too many elements")
    return out


def as_int(t: TLV) -> int:
    if t.cls != 0 or t.tag not in (2, 10):  # INTEGER or ENUMERATED
        raise AttestationError("ASN1", f"expected INTEGER/ENUMERATED, got tag {t.tag}")
    return int.from_bytes(t.value, "big", signed=True)


def as_octets(t: TLV) -> bytes:
    if t.cls != 0 or t.tag != 4:
        raise AttestationError("ASN1", f"expected OCTET STRING, got tag {t.tag}")
    return t.value


def as_bool(t: TLV) -> bool:
    if t.cls != 0 or t.tag != 1 or len(t.value) != 1:
        raise AttestationError("ASN1", "expected BOOLEAN")
    return t.value != b"\x00"  # tolerate non-DER TRUE (e.g. 0x01) like Google's verifier


# ---------------------------------------------------------------- KeyDescription
INT_TAGS = {2: "algorithm", 3: "keySize", 10: "ecCurve", 11: "mlDsaVariant", 200: "rsaPublicExponent",
            400: "activeDateTime", 401: "originationExpireDateTime", 402: "usageExpireDateTime",
            405: "usageCountLimit", 504: "userAuthType", 505: "authTimeout", 701: "creationDateTime",
            702: "origin", 705: "osVersion", 706: "osPatchLevel", 718: "vendorPatchLevel",
            719: "bootPatchLevel"}
SET_TAGS = {1: "purpose", 4: "blockMode", 5: "digest", 6: "padding", 203: "mgfDigest"}
NULL_TAGS = {7: "callerNonce", 303: "rollbackResistance", 703: "rollbackResistant", 305: "earlyBootOnly", 503: "noAuthRequired",
             506: "allowWhileOnBody", 507: "trustedUserPresenceReq", 508: "trustedConfirmationReq",
             509: "unlockedDeviceReq", 720: "deviceUniqueAttestation"}
BYTES_TAGS = {709: "attestationApplicationId", 710: "attestationIdBrand", 711: "attestationIdDevice",
              712: "attestationIdProduct", 713: "attestationIdSerial", 714: "attestationIdImei",
              715: "attestationIdMeid", 716: "attestationIdManufacturer", 717: "attestationIdModel",
              723: "attestationIdSecondImei", 724: "moduleHash"}


def parse_root_of_trust(t: TLV) -> dict:
    f = children(t)
    if len(f) not in (3, 4):
        raise AttestationError("ASN1", "RootOfTrust must have 3 or 4 fields")
    return {
        "verifiedBootKey": as_octets(f[0]),
        "deviceLocked": as_bool(f[1]),
        "verifiedBootState": VERIFIED_BOOT_STATE.get(as_int(f[2]), "UNKNOWN"),
        "verifiedBootHash": as_octets(f[3]) if len(f) == 4 else None,
    }


def parse_authorization_list(t: TLV) -> dict[str, Any]:
    if t.cls != 0 or t.tag != 16:
        raise AttestationError("ASN1", "AuthorizationList must be SEQUENCE")
    out: dict[str, Any] = {"_tags_in_order": True, "_unknown": {}}
    last = -1
    for el in children(t):
        if el.cls != 2:
            raise AttestationError("ASN1", "AuthorizationList element not context-tagged")
        if el.tag <= last:
            out["_tags_in_order"] = False  # seen on real devices: log, don't reject
        last = el.tag
        inner = children(el)  # EXPLICIT tagging -> exactly one inner TLV
        if len(inner) != 1:
            raise AttestationError("ASN1", f"tag {el.tag}: expected explicit single value")
        v = inner[0]
        if el.tag in INT_TAGS:
            out[INT_TAGS[el.tag]] = as_int(v)
        elif el.tag in SET_TAGS:
            out[SET_TAGS[el.tag]] = sorted(as_int(x) for x in children(v))
        elif el.tag in NULL_TAGS:
            out[NULL_TAGS[el.tag]] = True
        elif el.tag in BYTES_TAGS:
            out[BYTES_TAGS[el.tag]] = as_octets(v)
        elif el.tag == 704:
            out["rootOfTrust"] = parse_root_of_trust(v)
        else:
            out["_unknown"][el.tag] = v.raw
    return out


def parse_attestation_application_id(raw: bytes) -> dict:
    seq, _ = read_tlv(raw)
    pk_set, sig_set = children(seq)[:2]
    packages = []
    for p in children(pk_set):
        name, ver = children(p)[:2]
        packages.append((as_octets(name).decode("utf-8", "replace"), as_int(ver)))
    return {"packages": packages, "signatures": [as_octets(s) for s in children(sig_set)]}


@dataclasses.dataclass
class KeyDescription:
    attestation_version: int
    attestation_security_level: str
    keymint_version: int
    keymint_security_level: str
    challenge: bytes
    unique_id: bytes
    sw: dict
    hw: dict


def parse_key_description(ext_value: bytes) -> KeyDescription:
    top, end = read_tlv(ext_value)
    if end != len(ext_value) or top.tag != 16:
        raise AttestationError("ASN1", "KeyDescription must be a single SEQUENCE")
    f = children(top)
    if len(f) != 8:
        raise AttestationError("ASN1", f"KeyDescription has {len(f)} fields, expected 8")
    return KeyDescription(
        attestation_version=as_int(f[0]),
        attestation_security_level=SECURITY_LEVEL.get(as_int(f[1]), "UNKNOWN"),
        keymint_version=as_int(f[2]),
        keymint_security_level=SECURITY_LEVEL.get(as_int(f[3]), "UNKNOWN"),
        challenge=as_octets(f[4]),
        unique_id=as_octets(f[5]),
        sw=parse_authorization_list(f[6]),
        hw=parse_authorization_list(f[7]),
    )


# ---------------------------------------------------------------- chain checks
def spki_sha256(cert: x509.Certificate) -> str:
    der = cert.public_key().public_bytes(serialization.Encoding.DER,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def serial_hex(cert: x509.Certificate) -> str:
    return format(cert.serial_number, "x")  # lowercase, no leading zeros, base 16 ALWAYS


def chain_kind(chain: list[x509.Certificate]) -> str:
    """RKP: leaf <- 'O=TEE|StrongBox' <- 'Droid CA3' <- 'Droid CA2' <- root."""
    for c in chain[1:-1]:
        cn = c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        o = c.subject.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)
        if cn and cn[0].value == "Droid CA2" and o and o[0].value == "Google LLC":
            return "RKP"
    return "FACTORY"


@dataclasses.dataclass
class Verified:
    kd: KeyDescription
    kind: str
    root: str
    leaf_spki_sha256: str
    serials: list[str]
    attestation_cert_serial: str


def verify_chain(chain_der: list[bytes], *, expected_challenge: bytes, revoked: set[str],
                 now: dt.datetime, max_len: int = 8,
                 trusted_roots: dict[str, str] | None = None) -> Verified:
    if not 3 <= len(chain_der) <= max_len:
        raise AttestationError("CHAIN_LENGTH", str(len(chain_der)))
    try:
        chain = [x509.load_der_x509_certificate(d) for d in chain_der]
    except ValueError as e:
        raise AttestationError("CERT_PARSE", str(e))
    # leaf first, root last; each cert signed by the next one
    root = chain[-1]
    root_id = (trusted_roots if trusted_roots is not None else GOOGLE_ROOT_SPKI_SHA256).get(spki_sha256(root))
    if root_id is None:
        raise AttestationError("UNTRUSTED_ROOT", root.subject.rfc4514_string())
    kind = chain_kind(chain)
    for i, cert in enumerate(chain):
        issuer = chain[i + 1] if i + 1 < len(chain) else root  # root is self-signed
        try:
            cert.verify_directly_issued_by(issuer)  # name chaining + signature
        except (ValueError, TypeError, InvalidSignature) as e:
            raise AttestationError("BAD_SIGNATURE", f"cert {i}: {e}")
        # validity: skip the leaf (device clock sets it); skip expiry for factory chains (Google guidance)
        if i > 0:
            if cert.not_valid_before_utc > now:
                raise AttestationError("NOT_YET_VALID", f"cert {i}")
            if cert.not_valid_after_utc < now and kind == "RKP":
                raise AttestationError("EXPIRED", f"cert {i}")
    serials = [serial_hex(c) for c in chain]
    hit = [s for s in serials if s in revoked]
    if hit:
        raise AttestationError("REVOKED", ",".join(hit))
    # exactly one KeyDescription, and only in the leaf
    for i, c in enumerate(chain):
        has = any(e.oid == OID_KEY_DESCRIPTION for e in c.extensions)
        if (i == 0) != has:
            raise AttestationError("EXTENSION_PLACEMENT", f"cert {i}")
    ext = chain[0].extensions.get_extension_for_oid(OID_KEY_DESCRIPTION)
    kd = parse_key_description(ext.value.value)  # UnrecognizedExtension.value -> raw bytes
    if kd.challenge != expected_challenge:
        raise AttestationError("CHALLENGE_MISMATCH")
    return Verified(kd, kind, root_id, spki_sha256(chain[0]), serials, serials[1])
