from __future__ import annotations

from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from spare.attestation import cbor
from spare.attestation.chain import (
    OID_KEY_DESCRIPTION,
    OID_PROVISIONING_INFO,
    ChainKind,
    ExpiryPolicy,
    chain_fingerprint,
    verify_chain,
)
from spare.attestation.policy import Rule
from spare.attestation.roots import TrustAnchors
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
    earlier = verify_chain(chain, anchors, expiry=ExpiryPolicy.RKP_ONLY, as_of=NOW - timedelta(days=30))
    assert {v.detail for v in earlier.violations} == {"cert 1 not yet valid", "cert 2 not yet valid"}
    assert all(v.rule is Rule.EXPIRY for v in later.violations + earlier.violations)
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


def test_chain_fingerprint_is_length_prefixed() -> None:
    assert chain_fingerprint([b"ab", b"c"]) != chain_fingerprint([b"a", b"bc"])
    assert chain_fingerprint([b"ab"]) == chain_fingerprint([b"ab"])
