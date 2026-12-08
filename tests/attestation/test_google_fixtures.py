"""Golden tests against Google's real device chains (github.com/android/keyattestation testdata, Apache-2.0).

The chains are verified with a frozen "as of" time inside each RKP chain's validity window. They are not
Spare keys, so the Spare-specific rules (challenge, app id) must reject them; the chain and record layers
must accept them.
"""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from spare.attestation import policy as checks
from spare.attestation.bundle import VerifierConfig, verify_identity_chain
from spare.attestation.chain import ChainKind, ExpiryPolicy, verify_chain
from spare.attestation.policy import Rule
from spare.attestation.record import KmSecurityLevel, VerifiedBootState
from spare.attestation.roots import TrustAnchors
from spare.protocol.status import RejectReason as R

from .helpers import GOOGLE_FIXTURES, HOTKEY, dev_settings


def _utc(*args: int) -> datetime:
    return datetime(*args, tzinfo=timezone.utc)  # type: ignore[misc]


# name -> (as_of, kind, root label)
VALID = {
    "frankel_sdk37_TEE_EC_2026": (_utc(2026, 11, 14), ChainKind.RKP, "google-ec-key-attestation-ca1"),
    "tegu_sdk36_SB_EC_2026_ROOT": (_utc(2026, 3, 1), ChainKind.RKP, "google-ec-key-attestation-ca1"),
    "caiman_sdk36_TEE_EC_RKP": (_utc(2025, 9, 30), ChainKind.RKP, "google-rsa-f92009e853b6b045"),
    "caiman_sdk36_SB_EC_RKP": (_utc(2025, 9, 30), ChainKind.RKP, "google-rsa-f92009e853b6b045"),
    "akita_sdk34_TEE_RSA_BASE_IMEI": (_utc(2024, 9, 20), ChainKind.RKP, "google-rsa-f92009e853b6b045"),
    # Factory chains whose 2016 root expired on 24 May 2026: expiry is ignored for them.
    "sony-xperia10-iii_sdk33_TEE_EC": (_utc(2026, 12, 8), ChainKind.FACTORY, "google-rsa-f92009e853b6b045"),
    "blueline_sdk28_TEE_EC_NONE": (_utc(2026, 12, 8), ChainKind.FACTORY, "google-rsa-f92009e853b6b045"),
    "walleye_sdk27_TEE_EC_NONE": (_utc(2026, 12, 8), ChainKind.FACTORY, "google-rsa-f92009e853b6b045"),
    "tokay_sdk37_TEE_MLDSA_FACTORY": (_utc(2026, 12, 8), ChainKind.FACTORY, "google-rsa-f92009e853b6b045"),
}
_LEVELS = {"SOFTWARE": KmSecurityLevel.SOFTWARE, "TRUSTED_ENVIRONMENT": KmSecurityLevel.TRUSTED_ENVIRONMENT,
           "STRONG_BOX": KmSecurityLevel.STRONG_BOX}
_IDS = {"attestationIdBrand": "attestation_id_brand", "attestationIdDevice": "attestation_id_device",
        "attestationIdProduct": "attestation_id_product", "attestationIdManufacturer": "attestation_id_manufacturer",
        "attestationIdModel": "attestation_id_model", "attestationIdImei": "attestation_id_imei",
        "attestationIdSecondImei": "attestation_id_second_imei"}


def _chain(name: str) -> list[bytes]:
    certs = x509.load_pem_x509_certificates((GOOGLE_FIXTURES / f"{name}.pem").read_bytes())
    return [c.public_bytes(serialization.Encoding.DER) for c in certs]


def _expected(name: str) -> dict:
    return json.loads((GOOGLE_FIXTURES / f"{name}.json").read_text())


def _google_config() -> VerifierConfig:
    return VerifierConfig.from_settings(dev_settings(), TrustAnchors.google())


@pytest.mark.parametrize("name", sorted(VALID))
def test_chain_layer_accepts_real_chains(name: str) -> None:
    as_of, kind, label = VALID[name]
    report = verify_chain(_chain(name), TrustAnchors.google(), expiry=ExpiryPolicy.RKP_ONLY, as_of=as_of)
    assert report.violations == ()
    assert report.kind is kind and report.root_label == label
    assert report.key_description is not None


@pytest.mark.parametrize("name", sorted(VALID))
def test_record_layer_matches_googles_decoding(name: str) -> None:
    report = verify_chain(_chain(name), TrustAnchors.google(), expiry=ExpiryPolicy.IGNORE)
    kd = report.key_description
    assert kd is not None
    expected = _expected(name)
    hw_expected = expected["hardwareEnforced"]
    assert kd.attestation_version == int(expected["attestationVersion"]) and kd.known_version
    assert kd.keymint_version == int(expected["keyMintVersion"])
    assert kd.attestation_security_level == _LEVELS[expected["attestationSecurityLevel"]]
    assert kd.keymint_security_level == _LEVELS[expected["keyMintSecurityLevel"]]
    assert kd.challenge == base64.b64decode(expected["attestationChallenge"])
    assert kd.unique_id == b"" and kd.unknown_tags == ()
    assert kd.hardware_enforced.os_patch_level == int(hw_expected["osPatchLevel"])
    assert kd.hardware_enforced.purpose == {int(p) for p in hw_expected["purposes"]}
    assert kd.hardware_enforced.algorithm == int(hw_expected["algorithms"])
    rot = kd.root_of_trust
    assert rot is not None
    assert rot.device_locked == hw_expected["rootOfTrust"]["deviceLocked"]
    assert rot.state is VerifiedBootState[hw_expected["rootOfTrust"]["verifiedBootState"]]
    assert rot.verified_boot_key == base64.b64decode(hw_expected["rootOfTrust"]["verifiedBootKey"])
    assert (rot.verified_boot_hash is None) == ("verifiedBootHash" not in hw_expected["rootOfTrust"])
    for json_name, attribute in _IDS.items():
        assert kd.id_text(attribute) == hw_expected.get(json_name)
    app_expected = expected["softwareEnforced"]["attestationApplicationId"]
    app = checks.parse_attestation_application_id(kd.software_enforced.attestation_application_id or b"")
    assert app.package_names == {p["name"] for p in app_expected["packages"]}
    assert app.signature_digests == {base64.b64decode(s) for s in app_expected["signatures"]}
    if "moduleHash" in expected["softwareEnforced"]:
        assert kd.software_enforced.module_hash == base64.b64decode(expected["softwareEnforced"]["moduleHash"])


def test_rkp_expiry_is_live_at_real_now() -> None:
    report = verify_chain(_chain("frankel_sdk37_TEE_EC_2026"), TrustAnchors.google(), expiry=ExpiryPolicy.RKP_ONLY,
                          as_of=_utc(2026, 12, 8))
    assert [v.detail for v in report.violations] == ["cert 1 expired"]
    assert all(v.rule is Rule.EXPIRY for v in report.violations)


def test_rkp_level_from_attestation_certificate() -> None:
    report = verify_chain(_chain("caiman_sdk36_SB_EC_RKP"), TrustAnchors.google(), expiry=ExpiryPolicy.IGNORE)
    assert report.rkp_attested_level == "StrongBox"
    assert report.provisioning_info is not None and report.provisioning_info.certs_issued == 32


@pytest.mark.parametrize(("name", "reasons"), [
    ("frankel_sdk37_TEE_EC_2026", {R.CHALLENGE, R.APP_ID, R.ID_FIELDS}),
    ("tegu_sdk36_SB_EC_2026_ROOT", {R.CHALLENGE, R.APP_ID, R.ID_FIELDS}),
    ("caiman_sdk36_TEE_EC_RKP", {R.CHALLENGE, R.APP_ID}),
    ("caiman_sdk36_SB_EC_RKP", {R.CHALLENGE, R.APP_ID}),
    ("sony-xperia10-iii_sdk33_TEE_EC", {R.CHALLENGE, R.APP_ID}),
    ("akita_sdk34_TEE_RSA_BASE_IMEI", {R.CHALLENGE, R.APP_ID, R.KEY_PARAMS, R.NOT_LOCKED, R.NOT_VERIFIED_BOOT}),
    ("walleye_sdk27_TEE_EC_NONE", {R.CHALLENGE, R.APP_ID, R.ID_FIELDS, R.NOT_LOCKED, R.NOT_VERIFIED_BOOT}),
    ("marlin_sdk29_TEE_EC_NONE", {R.UNTRUSTED_ROOT, R.SECURITY_LEVEL, R.NOT_LOCKED, R.NOT_VERIFIED_BOOT,
                                  R.CHALLENGE, R.APP_ID, R.ID_FIELDS}),
])
def test_policy_reasons_on_real_chains(name: str, reasons: set[R]) -> None:
    verdict = verify_identity_chain(_chain(name), miner_hotkey=HOTKEY, config=_google_config())
    assert not verdict.ok
    assert set(verdict.reasons) == reasons, [v.detail for v in verdict.findings]


def test_serial_rules_on_real_imei_chain() -> None:
    report = verify_chain(_chain("akita_sdk34_TEE_RSA_BASE_IMEI"), TrustAnchors.google(), expiry=ExpiryPolicy.IGNORE)
    kd = report.key_description
    assert kd is not None
    details = [v.detail for v in checks.check_serial_id_fields(kd)]
    assert details == ["serial key lacks attested serial", "serial key attests IMEI/MEID, which Spare never requests"]
    assert [v.rule for v in checks.check_patch_age(kd, _utc(2026, 12, 8), 24)] == [Rule.PATCH_AGE]
    assert checks.check_patch_age(kd, _utc(2025, 12, 8), 24) == []


def test_software_root_is_untrusted() -> None:
    report = verify_chain(_chain("marlin_sdk29_TEE_EC_NONE"), TrustAnchors.google(), expiry=ExpiryPolicy.IGNORE)
    assert {v.rule for v in report.violations} == {Rule.ROOT} and report.kind is ChainKind.OTHER


def test_invalid_tags_not_in_ascending_order_are_tolerated() -> None:
    report = verify_chain(_chain("invalid_tags_not_in_ascending_order"), TrustAnchors.google(),
                          expiry=ExpiryPolicy.IGNORE)
    assert report.key_description is not None and not report.key_description.tags_in_order
    verdict = verify_identity_chain(_chain("invalid_tags_not_in_ascending_order"), miner_hotkey=HOTKEY,
                                    config=_google_config())
    assert "identity:tags_out_of_order" in verdict.flags


def test_malformed_rot_boolean_is_tolerated_and_flagged() -> None:
    verdict = verify_identity_chain(_chain("invalid_malformed_rot_device_locked"), miner_hotkey=HOTKEY,
                                    config=_google_config())
    assert "identity:non_der_boolean" in verdict.flags
    assert R.NOT_LOCKED not in verdict.reasons and R.BAD_CHAIN not in verdict.reasons


def test_negative_certs_issued_is_a_bad_chain() -> None:
    report = verify_chain(_chain("invalid_negative_certificates_issued"), TrustAnchors.google(),
                          expiry=ExpiryPolicy.IGNORE)
    details = [v.detail for v in report.violations]
    assert any(d.startswith("bad provisioning info") for d in details)
    assert Rule.ROOT in {v.rule for v in report.violations}  # Google's test root is not a production root


def test_zero_verified_boot_key_is_flagged_not_rejected() -> None:
    verdict = verify_identity_chain(_chain("caiman_sdk36_SB_EC_RKP"), miner_hotkey=HOTKEY, config=_google_config())
    assert "identity:zero_verified_boot_key" in verdict.flags
    assert R.NOT_LOCKED not in verdict.reasons and R.NOT_VERIFIED_BOOT not in verdict.reasons
