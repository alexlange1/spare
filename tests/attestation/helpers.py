"""Shared builders for the attestation tests (bundles, custom chains, settings)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from spare.attestation import der
from spare.attestation.bundle import AnchorBlock, VerifierConfig
from spare.attestation.chain import OID_KEY_DESCRIPTION
from spare.attestation.roots import TrustAnchors, spki_sha256
from spare.attestation.simca import ChainOptions, SimCA, SimDevice
from spare.attestation.status import StatusList
from spare.config import Network, Settings
from spare.protocol.attest import (
    AttestationBundle,
    bundle_preimage,
    device_pub_from_spki,
    enroll_challenge,
    serial_challenge,
)
from spare.protocol.attest import anchor_block as anchor_block_of
from spare.protocol.common import b64e
from spare.protocol.devices import HostInfo

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "attestation"
GOOGLE_FIXTURES = FIXTURES / "google"

HOTKEY = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
OTHER_HOTKEY = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
VALIDATOR_HOTKEY = "5FLSigC9HGRKVhB9FiEo4Y3koPsNmBmLJbpXg2mp1hXcS59Y"
DEV_GENESIS = "11" * 32
ANCHOR_HASH = "ab" * 32
NOW = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
PERIOD = 5
SIM_SEED = b"spare-attestation-tests"


def dev_settings(**overrides: object) -> Settings:
    """Mock-network settings with google+sim anchors and no status list."""
    return Settings(network=Network.MOCK, trust_anchors="google+sim", status_list="none",
                    **overrides)  # type: ignore[arg-type]


def sim_anchors(ca: SimCA, settings: Settings | None = None) -> TrustAnchors:
    return TrustAnchors.from_settings(settings or dev_settings(), DEV_GENESIS, sim_root_spki_sha256=ca.root_spki_sha256)


def anchors_pinning(root: x509.Certificate) -> TrustAnchors:
    """Dev anchors that pin an arbitrary test root (through the sim-root slot)."""
    return TrustAnchors.from_settings(dev_settings(), DEV_GENESIS, sim_root_spki_sha256=spki_sha256(root))


def verifier_config(ca: SimCA, settings: Settings | None = None) -> VerifierConfig:
    settings = settings or dev_settings()
    return VerifierConfig.from_settings(settings, sim_anchors(ca, settings))


def spki(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def empty_status(fetched_at: datetime = NOW) -> StatusList:
    return StatusList.parse(b'{"entries": {}}', fetched_at=fetched_at, source="test")


@dataclass
class BundleKit:
    bundle: AttestationBundle
    anchor: AnchorBlock
    identity_key: ec.EllipticCurvePrivateKey
    serial_key: ec.EllipticCurvePrivateKey
    identity_chain: list[bytes]
    serial_chain: list[bytes]


@dataclass
class BundleFactory:
    """Builds a phone's K_id + K_ser bundle under a SimCA, with knobs for every negative case."""

    ca: SimCA
    attest_period_blocks: int = 1200
    device: SimDevice = field(default_factory=SimDevice)

    def make(self, *, identity_options: ChainOptions | None = None, serial_options: ChainOptions | None = None,
             serial_device: SimDevice | None = None, miner_hotkey: str = HOTKEY, enroll_hotkey: str | None = None,
             attest_period: int = PERIOD, anchor_block: int | None = None, anchor_hash: str = ANCHOR_HASH,
             serial_now: datetime = NOW, identity_key: ec.EllipticCurvePrivateKey | None = None,
             signer: ec.EllipticCurvePrivateKey | None = None, device_pub: str | None = None) -> BundleKit:
        identity_key = identity_key or ec.generate_private_key(ec.SECP256R1())
        serial_key = ec.generate_private_key(ec.SECP256R1())
        identity_chain = self.ca.make_identity_chain(
            identity_key.public_key(), challenge=enroll_challenge(enroll_hotkey or miner_hotkey), device=self.device,
            now=NOW - timedelta(days=400), options=identity_options)
        challenge = serial_challenge(anchor_hash, miner_hotkey, spki(identity_key))
        serial_chain = self.ca.make_serial_chain(serial_key.public_key(), challenge=challenge,
                                                 device=serial_device or self.device, now=serial_now,
                                                 options=serial_options)
        serial_spki = x509.load_der_x509_certificate(serial_chain[0]).public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        signature = (signer or identity_key).sign(bundle_preimage(anchor_hash, miner_hotkey, serial_spki),
                                                  ec.ECDSA(hashes.SHA256()))
        block = anchor_block_of(attest_period, self.attest_period_blocks) if anchor_block is None else anchor_block
        bundle = AttestationBundle(
            miner_hotkey=miner_hotkey, device_pub=device_pub or device_pub_from_spki(spki(identity_key)),
            attest_period=attest_period, anchor_block=block, anchor_block_hash=anchor_hash,
            identity_chain=[b64e(c) for c in identity_chain], serial_chain=[b64e(c) for c in serial_chain],
            identity_sig=b64e(signature), host=HostInfo(country="DE"), created_ms=int(NOW.timestamp() * 1000))
        anchor = AnchorBlock(number=block, block_hash=anchor_hash, timestamp=serial_now)
        return BundleKit(bundle, anchor, identity_key, serial_key, identity_chain, serial_chain)


# ---------------------------------------------------------------------------------------------- raw certificates


def name(**attributes: str) -> x509.Name:
    oids = {"CN": NameOID.COMMON_NAME, "O": NameOID.ORGANIZATION_NAME, "SN": NameOID.SERIAL_NUMBER,
            "T": NameOID.TITLE}
    return x509.Name([x509.NameAttribute(oids[k], v) for k, v in attributes.items()])


def make_cert(subject: x509.Name, issuer: x509.Name, public_key: ec.EllipticCurvePublicKey,
              signer: ec.EllipticCurvePrivateKey, *, serial: int = 1000, not_before: datetime = NOW - timedelta(days=1),
              not_after: datetime = NOW + timedelta(days=10),
              extensions: tuple[tuple[x509.ObjectIdentifier, bytes], ...] = ()) -> x509.Certificate:
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(public_key)
               .serial_number(serial).not_valid_before(not_before).not_valid_after(not_after))
    for oid, raw in extensions:
        builder = builder.add_extension(x509.UnrecognizedExtension(oid, raw), critical=False)
    return builder.sign(signer, hashes.SHA256())


def to_der(certs: list[x509.Certificate]) -> list[bytes]:
    return [c.public_bytes(serialization.Encoding.DER) for c in certs]


def minimal_key_description(challenge: bytes = b"c" * 32, *, version: int = 400) -> bytes:
    rot = der.encode_sequence([der.encode_octets(bytes(32)), der.encode_bool(True), der.encode_int(0, enumerated=True),
                               der.encode_octets(bytes(32))])
    hw = der.encode_sequence([der.encode_explicit(704, rot)])
    return der.encode_sequence([der.encode_int(version), der.encode_int(1, enumerated=True), der.encode_int(version),
                                der.encode_int(1, enumerated=True), der.encode_octets(challenge),
                                der.encode_octets(b""), der.encode_sequence([]), hw])


@dataclass
class FactoryChain:
    """A factory-keybox-shaped chain (SERIALNUMBER intermediates) whose CA certificates are long expired."""

    root_key: ec.EllipticCurvePrivateKey
    ders: list[bytes]


def factory_chain(*, expired: bool = True, kd: bytes | None = None) -> FactoryChain:
    root_key = ec.generate_private_key(ec.SECP384R1())
    mid_key = ec.generate_private_key(ec.SECP256R1())
    att_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    end = NOW - timedelta(days=200) if expired else NOW + timedelta(days=200)
    start = NOW - timedelta(days=4000)
    root_n, mid_n, att_n = name(SN="f92009e853b6b045"), name(T="TEE", SN="87f4514475ba0a2b"), name(
        T="TEE", SN="3e7fb6a1ee4bd568")
    root = make_cert(root_n, root_n, root_key.public_key(), root_key, not_before=start, not_after=end)
    mid = make_cert(mid_n, root_n, mid_key.public_key(), root_key, not_before=start, not_after=end)
    att = make_cert(att_n, mid_n, att_key.public_key(), mid_key, not_before=start, not_after=end)
    leaf = make_cert(name(CN="Android Keystore Key"), att_n, leaf_key.public_key(), att_key, serial=1,
                     extensions=((OID_KEY_DESCRIPTION, kd or minimal_key_description()),))
    return FactoryChain(root_key, to_der([leaf, att, mid, root]))
