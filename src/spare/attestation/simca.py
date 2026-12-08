"""The Spare SIMULATION CA: attestation chains for simulated phones and tests (dev networks only).

Chains are structurally identical to real RKP Pixel chains (research brief 02, §3)::

    [0] CN=Android Keystore Key        leaf, serial 1, 1970..2048, KeyDescription v400 (.17)
    [1] O=TEE|StrongBox, CN=<32 hex>   EC P-256, 14-day validity, provisioning info (.30, CBOR)
    [2] CN=Droid CA3, O=Google LLC     EC P-256, 70-day validity, signed ecdsa-with-SHA384
    [3] CN=Droid CA2, O=Google LLC     EC P-384 (the persisted sim *intermediate*)
    [4] CN=Spare Simulation Attestation Root (the persisted sim *root*, EC P-384)

Only the root's SPKI SHA-256 (:attr:`SimCA.root_spki_sha256`) distinguishes them from Google's: a validator
accepts them only when :class:`~spare.attestation.roots.TrustAnchors` pins that root, which in turn requires
``spare.config.allow_sim_root``. ``ChainOptions(factory=True)`` builds a factory-keybox shaped chain instead, the
shape of Google's (leaf <- the CA's one batch attestation key <- a factory intermediate <- root, both CA subjects
with a ``SERIALNUMBER``), as a leaked keybox would.

The simulated phone owns its software keys and passes the leaf PUBLIC key in; this CA signs the leaf with a
fresh per-chain attestation key under the sim intermediate. :class:`ChainOptions` has a knob for every
negative case the validator must catch.
"""

from __future__ import annotations

import hashlib
import logging
import os
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.types import CertificatePublicKeyTypes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

from ..config import SimPhoneSpec
from ..protocol.agent import AGENT_PACKAGE
from ..protocol.devices import SecurityLevel
from . import cbor, der
from .chain import OID_KEY_DESCRIPTION, OID_PROVISIONING_INFO
from .record import Algorithm, EcCurve, KeyOrigin, KeyPurpose, KmSecurityLevel, VerifiedBootState
from .roots import spki_sha256

logger = logging.getLogger(__name__)

SIM_AGENT_SIGNING_DIGEST = hashlib.sha256(b"spare/sim-agent-signing-cert/v1").digest()
"""Signing-certificate digest the sim agent "is signed with" (allowed only together with the sim root)."""

SIM_ATTESTATION_VERSION = 400
SIM_ROOT_NAME = x509.Name([
    x509.NameAttribute(NameOID.COMMON_NAME, "Spare Simulation Attestation Root"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Spare Simulation"),
])
_CA2_NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Droid CA2"),
                       x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Google LLC")])
_CA3_NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Droid CA3"),
                       x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Google LLC")])
_LEAF_NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Android Keystore Key")])
_CA_START = datetime(2025, 1, 1, tzinfo=UTC)
_ROOT_END = datetime(2055, 1, 1, tzinfo=UTC)
_INTERMEDIATE_END = datetime(2050, 1, 1, tzinfo=UTC)
_LEAF_START = datetime(1970, 1, 1, tzinfo=UTC)
_LEAF_END = datetime(2048, 1, 1, tzinfo=UTC)
_P384_ORDER = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
                  "581a0db248b0a77aecec196accc52973", 16)
_FILES = ("root.key.pem", "root.crt.pem", "intermediate.key.pem", "intermediate.crt.pem")
_LEVEL_CODES = {SecurityLevel.SOFTWARE: KmSecurityLevel.SOFTWARE,
                SecurityLevel.TEE: KmSecurityLevel.TRUSTED_ENVIRONMENT,
                SecurityLevel.STRONGBOX: KmSecurityLevel.STRONG_BOX}
_RKP_O_NAMES = {SecurityLevel.SOFTWARE: "Software", SecurityLevel.TEE: "TEE", SecurityLevel.STRONGBOX: "StrongBox"}


class SimCAError(RuntimeError):
    """The sim CA material is missing, inconsistent or unusable."""


@dataclass(frozen=True)
class SimDevice:
    """Facts a simulated phone attests (device properties, serial, OS version and patch levels)."""

    manufacturer: str = "Google"
    brand: str = "google"
    model: str = "Pixel 8a"
    device: str = "akita"
    product: str = "akita"
    serial: str = "SIM0000000000000"
    os_version: int = 160000  # MMmmpp
    os_patch_level: int = 202611  # YYYYMM
    vendor_patch_level: int = 20261105  # YYYYMMDD
    boot_patch_level: int = 20261105

    @classmethod
    def from_phone_spec(cls, spec: SimPhoneSpec, serial: str) -> SimDevice:
        """Device facts for a configured :class:`~spare.config.SimPhoneSpec` and its (derived) serial."""
        major, _, minor = spec.android_release.partition(".")
        os_version = int(major) * 10000 + (int(minor) * 100 if minor else 0)
        patch_day = spec.patch_level * 100 + 5
        code = spec.model.lower().replace(" ", "")
        return cls(manufacturer=spec.manufacturer, brand=spec.brand, model=spec.model, device=code, product=code,
                   serial=serial, os_version=os_version, os_patch_level=spec.patch_level,
                   vendor_patch_level=patch_day, boot_patch_level=patch_day)


@dataclass(frozen=True)
class ChainOptions:
    """Knobs for building honest and dishonest chains. The defaults produce a chain that passes."""

    security_level: SecurityLevel = SecurityLevel.TEE  # SOFTWARE: everything software enforced, no RootOfTrust
    locked: bool = True
    verified_boot: bool = True
    untrusted_root: bool = False  # sign under an unpinned twin CA
    corrupt_challenge: bool = False
    include_serial: bool = True  # serial chain only: attest the serial number
    include_imei: bool = False  # serial chain only: attest an IMEI (Spare never requests one)
    patch_level: int | None = None  # override the device's osPatchLevel
    model: str | None = None  # override the attested model
    app_package: str = AGENT_PACKAGE
    app_signing_digest: bytes = SIM_AGENT_SIGNING_DIGEST
    origin: KeyOrigin = KeyOrigin.GENERATED
    lost_device: bool = False  # provisioning info is_lost_device
    extra_hw_tags: tuple[tuple[int, bytes], ...] = ()  # (tag, DER inner value), e.g. unknown future tags
    factory: bool = False  # a factory (keybox) chain under the CA's shared batch key instead of an RKP chain
    # factory chains only: certificates a keybox holder signs below the batch key, "rkp" (a "Droid CA2, Google LLC"
    # and an O=TEE attestation certificate, to pass for an RKP chain) or "per_phone" (a fresh SERIALNUMBER CA)
    keybox_forgery: Literal["rkp", "per_phone"] | None = None

    @classmethod
    def from_phone_spec(cls, spec: SimPhoneSpec) -> ChainOptions:
        """Options matching a :class:`~spare.config.SimPhoneSpec` (root, level, lock, boot, ID attestation)."""
        return cls(security_level=spec.security_level, locked=spec.locked, verified_boot=spec.verified_boot,
                   untrusted_root=spec.root == "untrusted", include_serial=spec.id_attestation)


def _derive_p384(seed: bytes, label: bytes) -> ec.EllipticCurvePrivateKey:
    okm = HKDF(algorithm=hashes.SHA384(), length=64, salt=b"spare/simca/v1", info=label).derive(seed)
    return ec.derive_private_key(int.from_bytes(okm, "big") % (_P384_ORDER - 1) + 1, ec.SECP384R1())


def _ca_cert(subject: x509.Name, issuer: x509.Name, public_key: CertificatePublicKeyTypes,
             signer: ec.EllipticCurvePrivateKey, serial: int, not_before: datetime, not_after: datetime,
             *, hash_algorithm: hashes.SHA256 | hashes.SHA384,
             extensions: tuple[tuple[x509.ObjectIdentifier, bytes], ...] = (),
             deterministic: bool = False) -> x509.Certificate:
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(public_key)
               .serial_number(serial).not_valid_before(not_before).not_valid_after(not_after)
               .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
               .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                                            key_encipherment=False, data_encipherment=False, key_agreement=False,
                                            key_cert_sign=True, crl_sign=True, encipher_only=False,
                                            decipher_only=False), critical=True))
    for oid, raw in extensions:
        builder = builder.add_extension(x509.UnrecognizedExtension(oid, raw), critical=False)
    return builder.sign(signer, hash_algorithm, ecdsa_deterministic=deterministic)


def _app_id(package: str, digest: bytes) -> bytes:
    package_info = der.encode_sequence([der.encode_octets(package.encode()), der.encode_int(1)])
    return der.encode_sequence([der.encode_set([package_info]), der.encode_set([der.encode_octets(digest)])])


def _authorization_list(entries: list[tuple[int, bytes]]) -> bytes:
    return der.encode_sequence(der.encode_explicit(tag, value) for tag, value in sorted(entries, key=lambda e: e[0]))


def _key_description(*, challenge: bytes, device: SimDevice, options: ChainOptions, now: datetime,
                     ids: dict[int, str]) -> bytes:
    level = _LEVEL_CODES[options.security_level]
    boot_key = hashlib.sha256(b"spare/sim-vbmeta-key").digest() if options.locked else bytes(32)
    boot_state = VerifiedBootState.VERIFIED if options.verified_boot else VerifiedBootState.UNVERIFIED
    root_of_trust = der.encode_sequence([
        der.encode_octets(boot_key), der.encode_bool(options.locked), der.encode_int(boot_state, enumerated=True),
        der.encode_octets(hashlib.sha256(b"spare/sim-boot-images").digest())])
    hw: list[tuple[int, bytes]] = [
        (1, der.encode_set([der.encode_int(KeyPurpose.SIGN)])),
        (2, der.encode_int(Algorithm.EC)),
        (3, der.encode_int(256)),
        (5, der.encode_set([der.encode_int(4)])),  # digest SHA-2-256
        (10, der.encode_int(EcCurve.P_256)),
        (503, der.encode_null()),
        (702, der.encode_int(options.origin)),
        (704, root_of_trust),
        (705, der.encode_int(device.os_version)),
        (706, der.encode_int(options.patch_level if options.patch_level is not None else device.os_patch_level)),
        (718, der.encode_int(device.vendor_patch_level)),
        (719, der.encode_int(device.boot_patch_level)),
    ]
    hw += [(tag, der.encode_octets(value.encode())) for tag, value in ids.items()]
    hw += list(options.extra_hw_tags)
    sw: list[tuple[int, bytes]] = [
        (701, der.encode_int(int(now.timestamp() * 1000))),
        (709, der.encode_octets(_app_id(options.app_package, options.app_signing_digest))),
    ]
    if options.security_level is SecurityLevel.SOFTWARE:
        sw, hw = sw + [entry for entry in hw if entry[0] != 704], []
    if options.corrupt_challenge:
        challenge = bytes([challenge[0] ^ 0xFF]) + challenge[1:] if challenge else b"\x00"
    return der.encode_sequence([
        der.encode_int(SIM_ATTESTATION_VERSION), der.encode_int(level, enumerated=True),
        der.encode_int(SIM_ATTESTATION_VERSION), der.encode_int(level, enumerated=True),
        der.encode_octets(challenge), der.encode_octets(b""),
        _authorization_list(sw), _authorization_list(hw)])


def _pkcs8(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


class SimCA:
    """Sim root + sim intermediate ("Droid CA2"). Build with :meth:`generate`, :meth:`from_seed`,
    :meth:`load` or :meth:`load_or_create`."""

    def __init__(self, root_key: ec.EllipticCurvePrivateKey, root_cert: x509.Certificate,
                 intermediate_key: ec.EllipticCurvePrivateKey, intermediate_cert: x509.Certificate) -> None:
        try:
            root_cert.verify_directly_issued_by(root_cert)
            intermediate_cert.verify_directly_issued_by(root_cert)
        except (ValueError, TypeError, InvalidSignature) as exc:
            raise SimCAError("inconsistent sim CA certificates") from exc
        if spki_sha256(root_cert) != hashlib.sha256(_spki(root_key)).hexdigest():
            raise SimCAError("root key does not match the root certificate")
        if spki_sha256(intermediate_cert) != hashlib.sha256(_spki(intermediate_key)).hexdigest():
            raise SimCAError("intermediate key does not match the intermediate certificate")
        self._root_key = root_key
        self._root_cert = root_cert
        self._intermediate_key = intermediate_key
        self._intermediate_cert = intermediate_cert
        self._untrusted_twin: SimCA | None = None
        self._batch: tuple[ec.EllipticCurvePrivateKey, x509.Certificate, x509.Certificate] | None = None

    # ------------------------------------------------------------------------------------ construction

    @classmethod
    def _build(cls, root_key: ec.EllipticCurvePrivateKey, intermediate_key: ec.EllipticCurvePrivateKey,
               serial_seed: bytes) -> SimCA:
        root_serial = int.from_bytes(hashlib.sha256(b"root" + serial_seed).digest()[:16], "big") >> 1
        ca2_serial = int.from_bytes(hashlib.sha256(b"ca2" + serial_seed).digest()[:16], "big") >> 1
        root = _ca_cert(SIM_ROOT_NAME, SIM_ROOT_NAME, root_key.public_key(), root_key, root_serial, _CA_START,
                        _ROOT_END, hash_algorithm=hashes.SHA384(), deterministic=True)
        ca2 = _ca_cert(_CA2_NAME, SIM_ROOT_NAME, intermediate_key.public_key(), root_key, ca2_serial, _CA_START,
                       _INTERMEDIATE_END, hash_algorithm=hashes.SHA384(), deterministic=True)
        return cls(root_key, root, intermediate_key, ca2)

    @classmethod
    def generate(cls) -> SimCA:
        """A fresh random CA."""
        return cls._build(ec.generate_private_key(ec.SECP384R1()), ec.generate_private_key(ec.SECP384R1()),
                          os.urandom(16))

    @classmethod
    def from_seed(cls, seed: bytes) -> SimCA:
        """A deterministic CA: the same seed yields byte-identical root and intermediate certificates."""
        if len(seed) < 8:
            raise SimCAError("sim CA seeds must be at least 8 bytes")
        return cls._build(_derive_p384(seed, b"root"), _derive_p384(seed, b"intermediate"), seed)

    @classmethod
    def load(cls, directory: Path) -> SimCA:
        """Load the four PEM files written by :meth:`save`."""
        paths = [directory / name for name in _FILES]
        try:
            root_key, root_pem, int_key, int_pem = (path.read_bytes() for path in paths)
        except OSError as exc:
            raise SimCAError(f"cannot read sim CA from {directory}: {exc}") from exc
        try:
            loaded = [serialization.load_pem_private_key(raw, password=None) for raw in (root_key, int_key)]
            certs = [x509.load_pem_x509_certificate(raw) for raw in (root_pem, int_pem)]
        except (ValueError, TypeError) as exc:
            raise SimCAError(f"unreadable sim CA PEM files in {directory}") from exc
        keys = [key for key in loaded if isinstance(key, ec.EllipticCurvePrivateKey)]
        if len(keys) != len(loaded):
            raise SimCAError("sim CA keys must be EC keys")
        return cls(keys[0], certs[0], keys[1], certs[1])

    @classmethod
    def load_or_create(cls, directory: Path, *, seed: bytes | None = None) -> SimCA:
        """Load the CA from ``directory``, or create it (from ``seed`` if given) and save it there."""
        if all((directory / name).exists() for name in _FILES):
            return cls.load(directory)
        ca = cls.from_seed(seed) if seed is not None else cls.generate()
        ca.save(directory)
        logger.info("created Spare simulation CA in %s (root SPKI %s)", directory, ca.root_spki_sha256)
        return ca

    def save(self, directory: Path) -> None:
        """Write the root and intermediate keys (mode 0600, unencrypted: dev only) and certificates as PEM."""
        directory.mkdir(parents=True, exist_ok=True)
        _write_private(directory / _FILES[0], _pkcs8(self._root_key))
        (directory / _FILES[1]).write_bytes(self._root_cert.public_bytes(serialization.Encoding.PEM))
        _write_private(directory / _FILES[2], _pkcs8(self._intermediate_key))
        (directory / _FILES[3]).write_bytes(self._intermediate_cert.public_bytes(serialization.Encoding.PEM))

    # ------------------------------------------------------------------------------------ public facts

    @property
    def root_cert(self) -> x509.Certificate:
        return self._root_cert

    @property
    def root_spki_sha256(self) -> str:
        """SHA-256 of the sim root's SPKI: the pin for ``TrustAnchors.from_settings(sim_root_spki_sha256=...)``."""
        return spki_sha256(self._root_cert)

    # ------------------------------------------------------------------------------------ chains

    def make_identity_chain(self, leaf_public_key: CertificatePublicKeyTypes, *, challenge: bytes,
                            device: SimDevice, now: datetime, options: ChainOptions | None = None) -> list[bytes]:
        """``K_id`` chain (DER, leaf first): device properties (brand/device/product/manufacturer/model), no
        serial. ``challenge`` is ``spare.protocol.attest.enroll_challenge(miner_hotkey)``."""
        options = options or ChainOptions()
        ids = self._device_properties(device, options)
        return self._chain(leaf_public_key, challenge=challenge, device=device, now=now, options=options, ids=ids)

    def make_serial_chain(self, leaf_public_key: CertificatePublicKeyTypes, *, challenge: bytes,
                          device: SimDevice, now: datetime, options: ChainOptions | None = None) -> list[bytes]:
        """``K_ser`` chain (DER, leaf first): device properties plus the serial (``ID_TYPE_BASE_INFO |
        ID_TYPE_SERIAL``). ``challenge`` is ``spare.protocol.attest.serial_challenge(...)``; ``now`` should be
        the key's creation time (the RKP certificates are valid from a day before to 13 days after)."""
        options = options or ChainOptions()
        ids = self._device_properties(device, options)
        if options.include_serial:
            ids[713] = device.serial
        if options.include_imei:
            ids[714] = "350000000000000"
        return self._chain(leaf_public_key, challenge=challenge, device=device, now=now, options=options, ids=ids)

    @staticmethod
    def _device_properties(device: SimDevice, options: ChainOptions) -> dict[int, str]:
        return {710: device.brand, 711: device.device, 712: device.product, 716: device.manufacturer,
                717: options.model if options.model is not None else device.model}

    def _twin(self) -> SimCA:
        if self._untrusted_twin is None:
            self._untrusted_twin = SimCA.from_seed(b"spare/simca/untrusted/" + self.root_spki_sha256.encode())
        return self._untrusted_twin

    def _batch_key(self) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate, x509.Certificate]:
        """The keybox batch attestation key every factory chain of this CA shares, its certificate, and the factory
        intermediate (under the root) that issued it."""
        if self._batch is None:
            factory_key = ec.generate_private_key(ec.SECP384R1())
            factory = _ca_cert(_factory_name(factory_key), SIM_ROOT_NAME, factory_key.public_key(), self._root_key,
                               x509.random_serial_number(), _CA_START, _INTERMEDIATE_END,
                               hash_algorithm=hashes.SHA384())
            key = ec.generate_private_key(ec.SECP256R1())
            cert = _ca_cert(_factory_name(key), factory.subject, key.public_key(), factory_key,
                            x509.random_serial_number(), _CA_START, _INTERMEDIATE_END, hash_algorithm=hashes.SHA256())
            self._batch = (key, cert, factory)
        return self._batch

    def _chain(self, leaf_public_key: CertificatePublicKeyTypes, *, challenge: bytes, device: SimDevice,
               now: datetime, options: ChainOptions, ids: dict[int, str]) -> list[bytes]:
        if now.tzinfo is None:
            raise SimCAError("now must be timezone aware")
        if options.untrusted_root:
            return self._twin()._chain(leaf_public_key, challenge=challenge, device=device, now=now,
                                       options=replace(options, untrusted_root=False), ids=ids)
        key_description = _key_description(challenge=challenge, device=device, options=options, now=now, ids=ids)
        if options.factory:
            batch_key, batch, factory = self._batch_key()
            signer, issuer, forged = batch_key, batch.subject, []
            for name in _forged_names(options.keybox_forgery):  # each one signed by the key above it
                key = ec.generate_private_key(ec.SECP256R1())
                forged.insert(0, _ca_cert(name, issuer, key.public_key(), signer, x509.random_serial_number(),
                                          now - timedelta(days=1), now + timedelta(days=13),
                                          hash_algorithm=hashes.SHA256()))
                signer, issuer = key, name
            leaf = _leaf_cert(leaf_public_key, issuer, key_description, signer)
            certs = (leaf, *forged, batch, factory, self._root_cert)
            return [cert.public_bytes(serialization.Encoding.DER) for cert in certs]
        ca3_key = ec.generate_private_key(ec.SECP256R1())
        attestation_key = ec.generate_private_key(ec.SECP256R1())
        ca3 = _ca_cert(_CA3_NAME, _CA2_NAME, ca3_key.public_key(), self._intermediate_key,
                       x509.random_serial_number(), now - timedelta(days=20), now + timedelta(days=50),
                       hash_algorithm=hashes.SHA384())
        attestation_name = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, _RKP_O_NAMES[options.security_level]),
            x509.NameAttribute(NameOID.COMMON_NAME, hashlib.sha256(_spki(attestation_key)).hexdigest()[:32]),
        ])
        provisioning: dict[int, object] = {1: 32}
        if options.lost_device:
            provisioning[6] = True
        attestation = _ca_cert(attestation_name, _CA3_NAME, attestation_key.public_key(), ca3_key,
                               x509.random_serial_number(), now - timedelta(days=1), now + timedelta(days=13),
                               hash_algorithm=hashes.SHA256(),
                               extensions=((OID_PROVISIONING_INFO, cbor.encode(provisioning)),))
        leaf = _leaf_cert(leaf_public_key, attestation_name, key_description, attestation_key)
        certs = (leaf, attestation, ca3, self._intermediate_cert, self._root_cert)
        return [cert.public_bytes(serialization.Encoding.DER) for cert in certs]


def _leaf_cert(public_key: CertificatePublicKeyTypes, issuer: x509.Name, key_description: bytes,
               signer: ec.EllipticCurvePrivateKey) -> x509.Certificate:
    return (x509.CertificateBuilder().subject_name(_LEAF_NAME).issuer_name(issuer).public_key(public_key)
            .serial_number(1).not_valid_before(_LEAF_START).not_valid_after(_LEAF_END)
            .add_extension(x509.UnrecognizedExtension(OID_KEY_DESCRIPTION, key_description), critical=False)
            .sign(signer, hashes.SHA256()))


def _spki(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _factory_name(key: ec.EllipticCurvePrivateKey) -> x509.Name:
    """A factory CA subject as Google writes them: ``T=TEE, SERIALNUMBER=<16 hex>``."""
    return x509.Name([x509.NameAttribute(NameOID.TITLE, "TEE"),
                      x509.NameAttribute(NameOID.SERIAL_NUMBER, hashlib.sha256(_spki(key)).hexdigest()[:16])])


def _forged_names(forgery: str | None) -> list[x509.Name]:
    """The subjects a keybox holder puts below its batch key, from the batch key down (see ``ChainOptions``)."""
    if forgery == "rkp":
        return [_CA2_NAME, x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TEE"),
                                      x509.NameAttribute(NameOID.COMMON_NAME, os.urandom(16).hex())])]
    if forgery == "per_phone":
        return [x509.Name([x509.NameAttribute(NameOID.TITLE, "TEE"),
                           x509.NameAttribute(NameOID.SERIAL_NUMBER, os.urandom(8).hex())])]
    return []
