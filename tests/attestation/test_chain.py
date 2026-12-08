from __future__ import annotations

import random
import secrets
from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from spare.attestation import cbor
from spare.attestation import chain as chain_module
from spare.attestation.chain import (
    OID_KEY_DESCRIPTION,
    OID_PROVISIONING_INFO,
    ChainKind,
    ExpiryPolicy,
    chain_fingerprint,
    chain_kind,
    verify_chain,
)
from spare.attestation.policy import Rule
from spare.attestation.roots import TrustAnchors, spki_sha256
from spare.attestation.simca import ChainOptions, SimCA, SimDevice

from .helpers import (
    NOW,
    anchors_pinning,
    factory_chain,
    make_cert,
    minimal_key_description,
    name,
    sim_anchors,
    to_der,
)


def _sim_chain(ca: SimCA, **options: object) -> list[bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    return ca.make_serial_chain(key.public_key(), challenge=b"c" * 32, device=SimDevice(), now=NOW,
                                options=ChainOptions(**options))  # type: ignore[arg-type]


def _rules(report_violations: tuple) -> set[Rule]:
    return {v.rule for v in report_violations}


def test_valid_sim_chain(sim_ca: SimCA) -> None:
    chain = _sim_chain(sim_ca)
    report = verify_chain(chain, sim_anchors(sim_ca), expiry=ExpiryPolicy.RKP_ONLY, as_of=NOW)
    assert report.violations == ()
    assert report.kind is ChainKind.RKP and report.root_label == "spare-sim" and report.rkp_attested_level == "TEE"
    assert report.key_description is not None and report.key_description.challenge == b"c" * 32
    assert report.provisioning_info is not None and report.provisioning_info.certs_issued == 32
    assert report.cert_serials[0] == "1" and len(report.cert_serials) == 5
    assert report.leaf_spki_der is not None


def test_untrusted_root(sim_ca: SimCA) -> None:
    report = verify_chain(_sim_chain(sim_ca, untrusted_root=True), sim_anchors(sim_ca),
                          expiry=ExpiryPolicy.RKP_ONLY, as_of=NOW)
    assert _rules(report.violations) == {Rule.ROOT}
    google_only = verify_chain(_sim_chain(sim_ca), TrustAnchors.google(), expiry=ExpiryPolicy.IGNORE)
    assert _rules(google_only.violations) == {Rule.ROOT}


@pytest.mark.parametrize("length", [0, 1, 9])
def test_length_limits_are_fatal(sim_ca: SimCA, length: int) -> None:
    chain = (_sim_chain(sim_ca) * 2)[:length]
    report = verify_chain(chain, sim_anchors(sim_ca), expiry=ExpiryPolicy.IGNORE)
    assert report.certs == () and report.violations[0].fatal and report.violations[0].rule is Rule.CHAIN


def test_garbage_and_oversized_certificates_are_fatal(sim_ca: SimCA) -> None:
    chain = _sim_chain(sim_ca)
    for bad in (b"\x30\x03\x02\x01\x01", b"\x00" * 20_000):
        report = verify_chain([chain[0], bad, *chain[2:]], sim_anchors(sim_ca), expiry=ExpiryPolicy.IGNORE)
        assert report.violations[0].fatal and report.key_description is None


def test_wrong_order_breaks_signatures(sim_ca: SimCA) -> None:
    chain = _sim_chain(sim_ca)
    swapped = [chain[1], chain[0], *chain[2:]]
    report = verify_chain(swapped, sim_anchors(sim_ca), expiry=ExpiryPolicy.IGNORE)
    assert Rule.CHAIN in _rules(report.violations)


def test_leaf_signed_by_wrong_key(sim_ca: SimCA) -> None:
    chain = _sim_chain(sim_ca)
    attestation = x509.load_der_x509_certificate(chain[1])
    impostor = ec.generate_private_key(ec.SECP256R1())
    leaf = make_cert(name(CN="Android Keystore Key"), attestation.subject, impostor.public_key(), impostor,
                     extensions=((OID_KEY_DESCRIPTION, minimal_key_description()),))
    report = verify_chain([*to_der([leaf]), *chain[1:]], sim_anchors(sim_ca), expiry=ExpiryPolicy.IGNORE)
    assert any(v.detail == "cert 0 is not issued by cert 1" for v in report.violations)


def test_attestation_extension_on_non_leaf_and_missing_on_leaf() -> None:
    root_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    root_n = name(CN="Some Root")
    kd = minimal_key_description()
    root = make_cert(root_n, root_n, root_key.public_key(), root_key, extensions=((OID_KEY_DESCRIPTION, kd),))
    leaf = make_cert(name(CN="leaf"), root_n, leaf_key.public_key(), root_key)
    anchors = anchors_pinning(root)
    report = verify_chain(to_der([leaf, root]), anchors, expiry=ExpiryPolicy.IGNORE)
    details = [v.detail for v in report.violations]
    assert "attestation extension on non-leaf cert 1" in details
    assert "leaf has no attestation extension" in details and report.key_description is None


def test_provisioning_info_placement_and_parsing() -> None:
    root_key = ec.generate_private_key(ec.SECP256R1())
    root_n = name(CN="Root")
    prov = (OID_PROVISIONING_INFO, cbor.encode({1: 1}))
    root = make_cert(root_n, root_n, root_key.public_key(), root_key, extensions=(prov,))
    mid = make_cert(name(CN="Mid"), root_n, root_key.public_key(), root_key,
                    extensions=((OID_PROVISIONING_INFO, cbor.encode({1: -5})),))
    leaf = make_cert(name(CN="leaf"), name(CN="Mid"), root_key.public_key(), root_key,
                     extensions=((OID_KEY_DESCRIPTION, minimal_key_description()), prov))
    report = verify_chain(to_der([leaf, mid, root]), TrustAnchors.google(), expiry=ExpiryPolicy.IGNORE)
    details = [v.detail for v in report.violations]
    assert "provisioning-info extension on cert 0" in details
    assert "provisioning-info extension on cert 2" in details
    assert any(d.startswith("bad provisioning info") for d in details)


def test_unparseable_key_description_is_fatal() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    root_n = name(CN="Root")
    root = make_cert(root_n, root_n, key.public_key(), key)
    leaf = make_cert(name(CN="leaf"), root_n, key.public_key(), key, extensions=((OID_KEY_DESCRIPTION, b"\x30\x00"),))
    report = verify_chain(to_der([leaf, root]), TrustAnchors.google(), expiry=ExpiryPolicy.IGNORE)
    assert any(v.fatal and v.detail.startswith("bad KeyDescription") for v in report.violations)


def test_rkp_expiry_enforced_as_of_and_ignored_for_identity(sim_ca: SimCA) -> None:
    chain = _sim_chain(sim_ca)
    anchors = sim_anchors(sim_ca)
    later = verify_chain(chain, anchors, expiry=ExpiryPolicy.RKP_ONLY, as_of=NOW + timedelta(days=60))
    assert {v.detail for v in later.violations} == {"cert 1 expired", "cert 2 expired"}
    assert all(v.rule is Rule.EXPIRY for v in later.violations)
    # Certificates issued after as_of (an RKP key provisioned later in the attestation period) are fine.
    earlier = verify_chain(chain, anchors, expiry=ExpiryPolicy.RKP_ONLY, as_of=NOW - timedelta(days=30))
    assert earlier.violations == ()
    assert verify_chain(chain, anchors, expiry=ExpiryPolicy.IGNORE).violations == ()
    with pytest.raises(ValueError, match="timezone-aware"):
        verify_chain(chain, anchors, expiry=ExpiryPolicy.RKP_ONLY)
    with pytest.raises(ValueError):
        verify_chain(chain, anchors, expiry=ExpiryPolicy.RKP_ONLY, as_of=NOW.replace(tzinfo=None))


def test_leaf_validity_never_checked(sim_ca: SimCA) -> None:
    # The sim leaf is valid 1970..2048; check at a time after 2048 only fails the CA certificates.
    report = verify_chain(_sim_chain(sim_ca), sim_anchors(sim_ca), expiry=ExpiryPolicy.RKP_ONLY,
                          as_of=NOW.replace(year=2049))
    assert all(not v.detail.startswith("cert 0") for v in report.violations)


def test_factory_chain_expiry_ignored() -> None:
    chain = factory_chain(expired=True)
    anchors = anchors_pinning(x509.load_der_x509_certificate(chain.ders[-1]))
    report = verify_chain(chain.ders, anchors, expiry=ExpiryPolicy.RKP_ONLY, as_of=NOW)
    assert report.kind is ChainKind.FACTORY and report.violations == ()


def test_unrecognised_chain_kind_is_treated_like_rkp() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    root_n = name(CN="Root")
    root = make_cert(root_n, root_n, key.public_key(), key, not_after=NOW - timedelta(days=1),
                     not_before=NOW - timedelta(days=9))
    leaf = make_cert(name(CN="leaf"), root_n, key.public_key(), key,
                     extensions=((OID_KEY_DESCRIPTION, minimal_key_description()),))
    report = verify_chain(to_der([leaf, root]), TrustAnchors.google(), expiry=ExpiryPolicy.RKP_ONLY, as_of=NOW)
    assert report.kind is ChainKind.OTHER and Rule.EXPIRY in _rules(report.violations)


def test_factory_batch_key(sim_ca: SimCA) -> None:
    factory = [verify_chain(_sim_chain(sim_ca, factory=True), sim_anchors(sim_ca), expiry=ExpiryPolicy.RKP_ONLY,
                            as_of=NOW) for _ in range(2)]
    assert all(r.kind is ChainKind.FACTORY and r.violations == () and len(r.certs) == 4 for r in factory)
    assert factory[0].factory_batch == factory[1].factory_batch == spki_sha256(factory[0].certs[1])
    assert verify_chain(_sim_chain(sim_ca), sim_anchors(sim_ca), expiry=ExpiryPolicy.IGNORE).factory_batch is None


@pytest.mark.parametrize("forgery", ["rkp", "per_phone"])
def test_certificates_a_keybox_holder_adds_change_neither_kind_nor_batch(sim_ca: SimCA, forgery: str) -> None:
    """INC-DT-6: below its batch key a keybox holder can sign anything, a fake "Droid CA2" to pass for an RKP chain
    or a fresh CA per phone to spread over many batch keys. Kinds and batch keys are read from the root."""
    honest = verify_chain(_sim_chain(sim_ca, factory=True), sim_anchors(sim_ca), expiry=ExpiryPolicy.IGNORE)
    forged = [verify_chain(_sim_chain(sim_ca, factory=True, keybox_forgery=forgery), sim_anchors(sim_ca),
                           expiry=ExpiryPolicy.RKP_ONLY, as_of=NOW) for _ in range(3)]
    for report in forged:
        assert report.kind is ChainKind.FACTORY and report.rkp_attested_level is None
        assert report.factory_batch == honest.factory_batch
        assert [v.rule for v in report.violations] == [Rule.FACTORY_LAYERS]  # longer than Google's factory chains
    assert len({spki_sha256(r.certs[1]) for r in forged}) == 3  # what used to be counted as the batch key


def test_the_rkp_shape_is_anchored_at_the_root(sim_ca: SimCA) -> None:
    chain = [x509.load_der_x509_certificate(c) for c in _sim_chain(sim_ca)]
    assert chain_kind(chain) is ChainKind.RKP
    assert chain_kind([chain[0], chain[2], chain[1], chain[3], chain[4]]) is ChainKind.OTHER  # CA3 not at -3
    assert chain_kind([chain[0], chain[1], chain[2], chain[3], chain[3], chain[4]]) is ChainKind.OTHER  # 6 long
    key = ec.generate_private_key(ec.SECP256R1())
    not_tee = make_cert(name(O="Someone", CN="x"), chain[2].subject, key.public_key(), key)
    assert chain_kind([chain[0], not_tee, *chain[2:]]) is ChainKind.OTHER


def _issuer_chain(issuer_key: object) -> list[bytes]:
    """8 certificates whose every issuer (certificates 1 to 7) has ``issuer_key``; the signatures do not matter."""
    signer = ec.generate_private_key(ec.SECP256R1())
    names = [name(CN=f"c{i}") for i in range(8)]
    certs = [make_cert(names[i], names[min(i + 1, 7)], issuer_key if i else signer.public_key(),  # type: ignore[arg-type]
                       signer, extensions=((OID_KEY_DESCRIPTION, minimal_key_description()),) if i == 0 else ())
             for i in range(8)]
    return to_der(certs)


def _rsa_public(bits: int, exponent: int) -> rsa.RSAPublicKey:
    return rsa.RSAPublicNumbers(exponent, secrets.randbits(bits) | (1 << (bits - 1)) | 1).public_key()


@pytest.mark.parametrize("issuer_key", [
    pytest.param(_rsa_public(3072, (1 << 2999) | secrets.randbits(2999) | 1), id="rsa-3072-e3000"),
    pytest.param(_rsa_public(8192, 65537), id="rsa-8192"),
    pytest.param(ec.generate_private_key(ec.SECP521R1()).public_key(), id="ec-p521"),
    pytest.param(ed25519.Ed25519PrivateKey.generate().public_key(), id="ed25519"),
])
def test_issuer_keys_no_attestation_ca_uses_are_refused_before_any_signature_check(
        issuer_key: object, monkeypatch: pytest.MonkeyPatch) -> None:
    """INC-DT-8: 8 RSA-3072 issuers with 3000-bit exponents cost about 21 ms of signature checks per chain (an
    honest chain costs under 1 ms), and changing one leaf byte defeats the cache."""

    def no_signature_checks(certs: object) -> list[object]:
        raise AssertionError("a signature was checked")

    monkeypatch.setattr(chain_module, "_check_signatures", no_signature_checks)
    chain = _issuer_chain(issuer_key)
    report = verify_chain(chain, anchors_pinning(x509.load_der_x509_certificate(chain[-1])), expiry=ExpiryPolicy.IGNORE)
    (violation,) = report.violations
    assert violation.fatal and violation.rule is Rule.CHAIN and violation.detail.startswith("cert 1 has ")
    assert report.certs == () and report.leaf_spki_der is None


# ---------------------------------------------------------------------------------------------- malformed input

EC_PUBLIC_KEY = bytes.fromhex("06072a8648ce3d0201")  # id-ecPublicKey in a SubjectPublicKeyInfo
UNKNOWN_KEY = bytes.fromhex("06072a8648ce3d0209")
MALFORMED = {  # name -> (cert index, bytes to find, replacement)
    "leaf_key_algorithm": (0, EC_PUBLIC_KEY, UNKNOWN_KEY),
    "intermediate_key_algorithm": (2, EC_PUBLIC_KEY, UNKNOWN_KEY),
    "root_key_algorithm": (4, EC_PUBLIC_KEY, UNKNOWN_KEY),
    "subject_not_utf8": (1, b"\x0c\x03TEE", b"\x0c\x03\xff\xfe\xfd"),
    "certificate_version": (0, b"\xa0\x03\x02\x01\x02", b"\xa0\x03\x02\x01\x07"),
}


@pytest.mark.parametrize("case", sorted(MALFORMED))
def test_malformed_certificates_are_fatal_violations(sim_ca: SimCA, case: str) -> None:
    index, old, new = MALFORMED[case]
    chain = _sim_chain(sim_ca)
    assert chain[index].count(old) == 1
    chain[index] = chain[index].replace(old, new)
    for expiry, as_of in ((ExpiryPolicy.IGNORE, None), (ExpiryPolicy.RKP_ONLY, NOW)):
        report = verify_chain(chain, sim_anchors(sim_ca), expiry=expiry, as_of=as_of)
        assert report.violations[0].fatal and report.violations[0].rule is Rule.CHAIN, report.violations
        assert report.leaf_spki_der is None and report.cert_serials == () and report.factory_batch is None


def test_random_certificate_mutations_never_raise(sim_ca: SimCA) -> None:
    rng = random.Random(20261208)  # noqa: S311 - reproducible fuzzing, not crypto
    chains = [_sim_chain(sim_ca), _sim_chain(sim_ca, factory=True)]
    for _ in range(400):
        chain = list(rng.choice(chains))
        index = rng.randrange(len(chain))
        cert = bytearray(chain[index])
        for _ in range(rng.choice((1, 1, 2, 3))):
            cert[rng.randrange(len(cert))] ^= rng.randrange(1, 256)
        chain[index] = bytes(cert)
        report = verify_chain(chain, sim_anchors(sim_ca), expiry=ExpiryPolicy.RKP_ONLY, as_of=NOW)
        assert report.violations  # every flipped byte breaks a parse or a signature
        _ = (report.leaf_spki_der, report.cert_serials, report.factory_batch)


def test_random_extension_mutations_never_raise(sim_ca: SimCA) -> None:
    leaf, attestation = (x509.load_der_x509_certificate(c) for c in _sim_chain(sim_ca)[:2])
    key_description = leaf.extensions.get_extension_for_oid(OID_KEY_DESCRIPTION).value.value
    provisioning = attestation.extensions.get_extension_for_oid(OID_PROVISIONING_INFO).value.value
    key = ec.generate_private_key(ec.SECP256R1())
    root_n, mid_n = name(CN="Root"), name(CN="Mid")
    root = make_cert(root_n, root_n, key.public_key(), key)
    anchors = anchors_pinning(root)
    rng = random.Random(8)  # noqa: S311 - reproducible fuzzing, not crypto
    for _ in range(300):
        kd, prov = bytearray(key_description), bytearray(provisioning)
        target = rng.choice((kd, prov))
        for _ in range(rng.choice((1, 2, 4))):
            target[rng.randrange(len(target))] ^= rng.randrange(1, 256)
        mid = make_cert(mid_n, root_n, key.public_key(), key, extensions=((OID_PROVISIONING_INFO, bytes(prov)),))
        leaf_cert = make_cert(name(CN="leaf"), mid_n, key.public_key(), key,
                              extensions=((OID_KEY_DESCRIPTION, bytes(kd)),))
        report = verify_chain(to_der([leaf_cert, mid, root]), anchors, expiry=ExpiryPolicy.IGNORE)
        assert report.key_description is not None or any(v.rule is Rule.CHAIN for v in report.violations)


def test_chain_fingerprint_is_length_prefixed() -> None:
    assert chain_fingerprint([b"ab", b"c"]) != chain_fingerprint([b"a", b"bc"])
    assert chain_fingerprint([b"ab"]) == chain_fingerprint([b"ab"])
