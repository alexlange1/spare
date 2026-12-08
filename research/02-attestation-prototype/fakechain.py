"""Synthetic attestation chains for unit tests: fake root -> Droid CA2 -> Droid CA3 -> O=TEE -> leaf."""
from __future__ import annotations

import datetime as dt
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

OID_KEY_DESCRIPTION = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")
OID_PROVISIONING_INFO = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.30")


# ---------------- minimal DER encoder
def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag_byte: int, value: bytes) -> bytes:
    return bytes([tag_byte]) + _len(len(value)) + value


def der_int(v: int, tag: int = 0x02) -> bytes:
    n = (v.bit_length() + 8) // 8 or 1          # room for the sign bit
    return tlv(tag, v.to_bytes(n, "big", signed=True))


def der_enum(v: int) -> bytes: return der_int(v, 0x0A)
def der_octets(b: bytes) -> bytes: return tlv(0x04, b)
def der_bool(b: bool) -> bytes: return tlv(0x01, b"\xff" if b else b"\x00")
def der_null() -> bytes: return b"\x05\x00"
def der_seq(*items: bytes) -> bytes: return tlv(0x30, b"".join(items))
def der_set(*items: bytes) -> bytes: return tlv(0x31, b"".join(sorted(items)))  # DER SET OF ordering


def explicit(tag_no: int, inner: bytes) -> bytes:
    """[tag_no] EXPLICIT, context-specific, constructed; high-tag form for tag_no >= 31."""
    if tag_no < 31:
        head = bytes([0xA0 | tag_no])
    else:
        groups = []
        t = tag_no
        while True:
            groups.insert(0, t & 0x7F)
            t >>= 7
            if not t:
                break
        head = bytes([0xBF]) + bytes([g | 0x80 for g in groups[:-1]] + [groups[-1]])
    return head + _len(len(inner)) + inner


def authorization_list(fields: list[tuple[int, bytes]]) -> bytes:
    # fields: (tag, already-encoded inner value); emit in ascending tag order (canonical)
    return der_seq(*(explicit(t, v) for t, v in sorted(fields, key=lambda x: x[0])))


def attestation_application_id(pkg: str, version: int, sig_digests: list[bytes]) -> bytes:
    return der_seq(der_set(der_seq(der_octets(pkg.encode()), der_int(version))),
                   der_set(*(der_octets(d) for d in sig_digests)))


def key_description(*, challenge: bytes, version: int = 400, security_level: int = 1,
                    locked: bool = True, boot_state: int = 0, os_version: int = 160000,
                    os_patch: int = 202611, vendor_patch: int = 20261105, boot_patch: int = 20261105,
                    ids: dict[int, bytes] | None = None, sw_extra: list | None = None,
                    hw_extra: list | None = None) -> bytes:
    vb_key = hashlib.sha256(b"fake-oem-vbmeta-key").digest() if locked else bytes(32)
    rot = der_seq(der_octets(vb_key), der_bool(locked), der_enum(boot_state),
                  der_octets(hashlib.sha256(b"boot-images").digest()))
    hw = [
        (1, der_set(der_int(2), der_int(3))),        # purpose SIGN, VERIFY
        (2, der_int(3)),                              # algorithm EC
        (3, der_int(256)),                            # keySize
        (5, der_set(der_int(4))),                     # digest SHA-2-256
        (10, der_int(1)),                             # ecCurve P_256
        (503, der_null()),                            # noAuthRequired
        (702, der_int(0)),                            # origin GENERATED
        (704, rot),
        (705, der_int(os_version)),
        (706, der_int(os_patch)),
        (718, der_int(vendor_patch)),
        (719, der_int(boot_patch)),
    ]
    for tag, val in (ids or {}).items():              # 710..717, 723
        hw.append((tag, der_octets(val)))
    hw += hw_extra or []
    sw = [(701, der_int(1_795_000_000_000)),
          (709, der_octets(attestation_application_id("xyz.spare.agent", 7, [b"\x11" * 32])))]
    sw += sw_extra or []
    return der_seq(der_int(version), der_enum(security_level), der_int(version), der_enum(security_level),
                   der_octets(challenge), der_octets(b""),
                   authorization_list(sw), authorization_list(hw))


# ---------------- certificates
def _name(**kw) -> x509.Name:
    oids = {"CN": NameOID.COMMON_NAME, "O": NameOID.ORGANIZATION_NAME, "SN": NameOID.SERIAL_NUMBER}
    return x509.Name([x509.NameAttribute(oids[k], v) for k, v in kw.items()])


def _cert(subject, issuer, pub, signer, serial, nb, na, ca: bool, exts=()):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(pub)
         .serial_number(serial).not_valid_before(nb).not_valid_after(na))
    if ca:
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    for oid, raw, crit in exts:
        b = b.add_extension(x509.UnrecognizedExtension(oid, raw), critical=crit)
    return b.sign(signer, hashes.SHA256())


def make_rkp_chain(kd_der: bytes, now: dt.datetime, *, root_key=None,
                   extra_ext_on_attestation_cert: bool = False) -> tuple[list[bytes], ec.EllipticCurvePrivateKey]:
    root_key = root_key or ec.generate_private_key(ec.SECP384R1())
    ca2_key = ec.generate_private_key(ec.SECP384R1())
    ca3_key = ec.generate_private_key(ec.SECP256R1())
    att_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    d = dt.timedelta
    root_n = _name(CN="Fake Key Attestation CA1", O="Spare Test")
    ca2_n, ca3_n = _name(CN="Droid CA2", O="Google LLC"), _name(CN="Droid CA3", O="Google LLC")
    att_n = _name(O="TEE", CN="0123456789abcdef0123456789abcdef")
    root = _cert(root_n, root_n, root_key.public_key(), root_key, 0x84A9, now - d(days=400), now + d(days=3000), True)
    ca2 = _cert(ca2_n, root_n, ca2_key.public_key(), root_key, 0x9242, now - d(days=300), now + d(days=700), True)
    ca3 = _cert(ca3_n, ca2_n, ca3_key.public_key(), ca2_key, 0x34E5, now - d(days=20), now + d(days=50), True)
    att_exts = [(OID_PROVISIONING_INFO, bytes.fromhex("a1011829"), False)]
    if extra_ext_on_attestation_cert:
        att_exts.append((OID_KEY_DESCRIPTION, kd_der, False))
    att = _cert(att_n, ca3_n, att_key.public_key(), ca3_key, 0x0123456789ABCDEF, now - d(days=1),
                now + d(days=13), True, att_exts)
    leaf = _cert(_name(CN="Android Keystore Key"), att_n, leaf_key.public_key(), att_key, 1,
                 dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc), dt.datetime(2048, 1, 1, tzinfo=dt.timezone.utc),
                 False, [(OID_KEY_DESCRIPTION, kd_der, False)])
    ders = [c.public_bytes(serialization.Encoding.DER) for c in (leaf, att, ca3, ca2, root)]
    return ders, root_key
