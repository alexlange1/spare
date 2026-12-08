from __future__ import annotations

import stat
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from spare.attestation.chain import OID_KEY_DESCRIPTION, OID_PROVISIONING_INFO, ExpiryPolicy, verify_chain
from spare.attestation.policy import Rule
from spare.attestation.record import parse_attestation_application_id, parse_key_description
from spare.attestation.simca import SIM_AGENT_SIGNING_DIGEST, ChainOptions, SimCA, SimCAError, SimDevice
from spare.config import SimPhoneSpec
from spare.protocol.devices import SecurityLevel

from .helpers import NOW, SIM_SEED, sim_anchors


def _subject(der_bytes: bytes) -> str:
    return x509.load_der_x509_certificate(der_bytes).subject.rfc4514_string()


def test_seeded_ca_is_deterministic() -> None:
    a, b = SimCA.from_seed(SIM_SEED), SimCA.from_seed(SIM_SEED)
    pem = serialization.Encoding.PEM
    assert a.root_cert.public_bytes(pem) == b.root_cert.public_bytes(pem)
    assert a.root_spki_sha256 == b.root_spki_sha256
    assert SimCA.from_seed(b"another-seed").root_spki_sha256 != a.root_spki_sha256
    assert SimCA.generate().root_spki_sha256 != a.root_spki_sha256
    with pytest.raises(SimCAError):
        SimCA.from_seed(b"short")


def test_save_load_roundtrip(tmp_path: Path) -> None:
    ca = SimCA.load_or_create(tmp_path / "simca", seed=SIM_SEED)
    for name in ("root.key.pem", "intermediate.key.pem"):
        assert stat.S_IMODE((tmp_path / "simca" / name).stat().st_mode) == 0o600
    again = SimCA.load_or_create(tmp_path / "simca")
    assert again.root_spki_sha256 == ca.root_spki_sha256 == SimCA.from_seed(SIM_SEED).root_spki_sha256
    random_ca = SimCA.load_or_create(tmp_path / "random")
    assert SimCA.load(tmp_path / "random").root_spki_sha256 == random_ca.root_spki_sha256


def test_load_errors(tmp_path: Path, sim_ca: SimCA) -> None:
    with pytest.raises(SimCAError, match="cannot read"):
        SimCA.load(tmp_path)
    sim_ca.save(tmp_path / "a")
    SimCA.from_seed(b"different-seed").save(tmp_path / "b")
    (tmp_path / "a" / "intermediate.crt.pem").write_bytes((tmp_path / "b" / "intermediate.crt.pem").read_bytes())
    with pytest.raises(SimCAError, match="inconsistent"):
        SimCA.load(tmp_path / "a")
    (tmp_path / "b" / "root.key.pem").write_bytes((tmp_path / "b" / "intermediate.key.pem").read_bytes())
    with pytest.raises(SimCAError, match="root key"):
        SimCA.load(tmp_path / "b")
    (tmp_path / "b" / "root.crt.pem").write_bytes(b"garbage")
    with pytest.raises(SimCAError, match="unreadable"):
        SimCA.load(tmp_path / "b")


def test_chain_has_the_real_rkp_shape(sim_ca: SimCA) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    chain = sim_ca.make_serial_chain(key.public_key(), challenge=b"\x01" * 32, device=SimDevice(serial="ABC123"),
                                     now=NOW)
    certs = [x509.load_der_x509_certificate(c) for c in chain]
    assert len(certs) == 5
    assert certs[0].subject.rfc4514_string() == "CN=Android Keystore Key" and certs[0].serial_number == 1
    assert certs[0].not_valid_before_utc.year == 1970 and certs[0].not_valid_after_utc.year == 2048
    assert certs[1].subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value == "TEE"
    assert _subject(chain[2]) == "O=Google LLC,CN=Droid CA3" and _subject(chain[3]) == "O=Google LLC,CN=Droid CA2"
    assert (certs[1].not_valid_after_utc - certs[1].not_valid_before_utc).days == 14
    assert {e.oid for e in certs[0].extensions} == {OID_KEY_DESCRIPTION}
    assert OID_PROVISIONING_INFO in {e.oid for e in certs[1].extensions}
    assert isinstance(certs[3].public_key(), ec.EllipticCurvePublicKey) and certs[3].public_key().curve.key_size == 384
    kd = parse_key_description(certs[0].extensions.get_extension_for_oid(OID_KEY_DESCRIPTION).value.value)
    assert kd.attestation_version == 400 and kd.challenge == b"\x01" * 32 and kd.tags_in_order
    assert kd.id_text("attestation_id_serial") == "ABC123" and kd.id_text("attestation_id_model") == "Pixel 8a"
    app = parse_attestation_application_id(kd.software_enforced.attestation_application_id or b"")
    assert app.package_names == {"network.spare.agent"} and app.signature_digests == {SIM_AGENT_SIGNING_DIGEST}
    assert verify_chain(chain, sim_anchors(sim_ca), expiry=ExpiryPolicy.RKP_ONLY, as_of=NOW).violations == ()


def test_identity_chain_has_no_serial(sim_ca: SimCA) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    chain = sim_ca.make_identity_chain(key.public_key(), challenge=b"e" * 32, device=SimDevice(), now=NOW)
    kd = parse_key_description(
        x509.load_der_x509_certificate(chain[0]).extensions.get_extension_for_oid(OID_KEY_DESCRIPTION).value.value)
    assert kd.id_text("attestation_id_serial") is None and kd.id_text("attestation_id_brand") == "google"


def test_untrusted_twin_is_deterministic_and_unpinned(sim_ca: SimCA) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    options = ChainOptions(untrusted_root=True)
    first = sim_ca.make_identity_chain(key.public_key(), challenge=b"e" * 32, device=SimDevice(), now=NOW,
                                       options=options)
    second = SimCA.from_seed(SIM_SEED).make_identity_chain(key.public_key(), challenge=b"e" * 32, device=SimDevice(),
                                                            now=NOW, options=options)
    assert first[-1] == second[-1] and first[-1] != sim_ca.root_cert.public_bytes(serialization.Encoding.DER)
    report = verify_chain(first, sim_anchors(sim_ca), expiry=ExpiryPolicy.IGNORE)
    assert {v.rule for v in report.violations} == {Rule.ROOT}


def test_software_level_moves_everything_to_software_enforced(sim_ca: SimCA) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    chain = sim_ca.make_identity_chain(key.public_key(), challenge=b"e" * 32, device=SimDevice(), now=NOW,
                                       options=ChainOptions(security_level=SecurityLevel.SOFTWARE))
    kd = parse_key_description(
        x509.load_der_x509_certificate(chain[0]).extensions.get_extension_for_oid(OID_KEY_DESCRIPTION).value.value)
    assert kd.attestation_security_level == 0 and kd.root_of_trust is None
    assert kd.hardware_enforced.algorithm is None and kd.software_enforced.algorithm == 3


def test_from_phone_spec() -> None:
    spec = SimPhoneSpec(index=0, android_release="12.1", patch_level=202503, model="Pixel 7 Pro", root="untrusted",
                        security_level=SecurityLevel.STRONGBOX, locked=False, id_attestation=False)
    device = SimDevice.from_phone_spec(spec, "SER1")
    assert device.os_version == 120100 and device.os_patch_level == 202503 and device.vendor_patch_level == 20250305
    assert device.device == "pixel7pro" and device.serial == "SER1"
    options = ChainOptions.from_phone_spec(spec)
    assert options.untrusted_root and not options.locked and not options.include_serial
    assert options.security_level is SecurityLevel.STRONGBOX


def test_naive_time_refused(sim_ca: SimCA) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(SimCAError):
        sim_ca.make_serial_chain(key.public_key(), challenge=b"", device=SimDevice(), now=NOW.replace(tzinfo=None))
