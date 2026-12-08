from __future__ import annotations

import json
import random
from dataclasses import replace
from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from spare.attestation import der
from spare.attestation.bundle import (
    BundleVerdict,
    VerifierConfig,
    VerifierConfigError,
    android_release,
    parse_signing_digests,
    proves_ownership,
    sdk_for_os_version,
    verify_bundle,
    verify_identity_chain,
    verify_nonce_signature,
)
from spare.attestation.policy import RULE_REASON, PolicyConfig
from spare.attestation.record import KeyOrigin
from spare.attestation.roots import TrustAnchors
from spare.attestation.simca import SIM_AGENT_SIGNING_DIGEST, ChainOptions, SimCA, SimDevice
from spare.attestation.status import StatusList, serial_key
from spare.protocol.attest import device_id_from_attestation, device_pub_from_spki, enroll_challenge, nonce_preimage
from spare.protocol.common import b64d, b64e
from spare.protocol.devices import DeviceSpec, ScreenInfo, SecurityLevel
from spare.protocol.status import RejectReason

from .helpers import (
    HOTKEY,
    NOW,
    OTHER_HOTKEY,
    PERIOD,
    VALIDATOR_HOTKEY,
    BundleFactory,
    BundleKit,
    dev_settings,
    empty_status,
    spki,
    verifier_config,
)


def _verify(kit: BundleKit, config: VerifierConfig, **kwargs: object) -> BundleVerdict:
    params: dict[str, object] = {"config": config, "anchor": kit.anchor, "current_attest_period": PERIOD,
                                 "status_list": empty_status(), "now": NOW}
    params.update(kwargs)
    return verify_bundle(kit.bundle, **params)  # type: ignore[arg-type]


def _spec(**changes: object) -> DeviceSpec:
    base = DeviceSpec(manufacturer="Google", brand="google", model="Pixel 8a", model_slug="pixel-8a",
                      android_release="16", sdk_int=36, os_patch_level=202611, security_level=SecurityLevel.TEE,
                      screen=ScreenInfo(width=1080, height=2400, density_dpi=420))
    return base.model_copy(update=changes)


def test_honest_bundle_passes_with_attested_facts(factory: BundleFactory, config: VerifierConfig) -> None:
    kit = factory.make()
    verdict = _verify(kit, config, announced_spec=_spec())
    assert verdict.ok, verdict.violations
    assert verdict.reasons == () and verdict.shadow_reasons == ()
    assert verdict.device_pub == device_pub_from_spki(spki(kit.identity_key))
    assert verdict.identity_spki_der == spki(kit.identity_key)
    assert verdict.device_id == device_id_from_attestation("Google", "Pixel 8a", factory.device.serial)
    facts = verdict.facts
    assert (facts.manufacturer, facts.brand, facts.model, facts.model_slug) == ("Google", "google", "Pixel 8a",
                                                                                "pixel-8a")
    assert (facts.os_version, facts.android_release, facts.sdk_int, facts.os_patch_level) == (160000, "16", 36,
                                                                                              202611)
    assert facts.security_level is SecurityLevel.TEE and facts.identity_rkp and facts.serial_rkp
    assert len(verdict.cert_serials) == 10 and "sim_root" in verdict.flags
    device_verdict = verdict.to_device_verdict()
    assert device_verdict.ok and device_verdict.device_pub == verdict.device_pub


def test_previous_period_is_still_fresh(factory: BundleFactory, config: VerifierConfig) -> None:
    kit = factory.make(attest_period=PERIOD - 1)
    assert _verify(kit, config).ok


def test_identity_verdict_is_cacheable_and_checked(factory: BundleFactory, config: VerifierConfig) -> None:
    kit = factory.make()
    identity = verify_identity_chain(kit.identity_chain, miner_hotkey=HOTKEY, config=config)
    assert identity.ok and identity.device_pub == kit.bundle.device_pub
    assert _verify(kit, config, identity=identity).ok
    foreign = verify_identity_chain(kit.identity_chain, miner_hotkey=OTHER_HOTKEY, config=config)
    assert RejectReason.CHALLENGE in foreign.reasons
    assert _verify(kit, config, identity=foreign).ok  # mismatching cache entry is ignored and recomputed


def test_ownership_does_not_follow_relaxed_policy_modes(factory: BundleFactory, sim_ca: SimCA) -> None:
    """SEC2-2: with the challenge rule relaxed, a copied chain proved the victim's device_pub for any hotkey, and a
    squatter locked the owner out. Only dev networks may relax it now, and ownership ignores the modes anyway."""
    kit = factory.make()
    pub = kit.bundle.device_pub
    for relaxed in ("off", "shadow"):
        config = verifier_config(sim_ca, dev_settings(attestation_policy={"challenge": relaxed}))
        owner = verify_identity_chain(kit.identity_chain, miner_hotkey=HOTKEY, config=config)
        thief = verify_identity_chain(kit.identity_chain, miner_hotkey=OTHER_HOTKEY, config=config)
        assert proves_ownership(owner, pub)
        assert thief.ok and not proves_ownership(thief, pub)
    untrusted = factory.make(identity_options=ChainOptions(untrusted_root=True))
    rootless = verifier_config(sim_ca, dev_settings(attestation_policy={"root": "off"}))
    identity = verify_identity_chain(untrusted.identity_chain, miner_hotkey=HOTKEY, config=rootless)
    assert identity.ok and not proves_ownership(identity, untrusted.bundle.device_pub)


def test_identity_verdict_ignores_time(sim_ca: SimCA, config: VerifierConfig) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    old = sim_ca.make_identity_chain(key.public_key(), challenge=enroll_challenge(HOTKEY), device=SimDevice(),
                                     now=NOW - timedelta(days=3000))
    assert verify_identity_chain(old, miner_hotkey=HOTKEY, config=config).ok


# ---------------------------------------------------------------------------------------------- one test per reason


def _revoked_status(kit: BundleKit) -> StatusList:
    serial = x509.load_der_x509_certificate(kit.serial_chain[1]).serial_number
    payload = json.dumps({"entries": {serial_key(serial): {"status": "SUSPENDED"}}}).encode()
    return StatusList.parse(payload, fetched_at=NOW, source="test")


NEGATIVE_CASES = {
    "untrusted_root": ({"serial_options": ChainOptions(untrusted_root=True)}, {}, RejectReason.UNTRUSTED_ROOT),
    "rkp_expired_at_anchor": ({"serial_now": NOW - timedelta(days=60)}, {"anchor_ts": NOW},
                              RejectReason.BAD_CHAIN),
    "lost_device": ({"serial_options": ChainOptions(lost_device=True)}, {}, RejectReason.REVOKED),
    "not_locked": ({"serial_options": ChainOptions(locked=False)}, {}, RejectReason.NOT_LOCKED),
    "identity_not_locked": ({"identity_options": ChainOptions(locked=False)}, {}, RejectReason.NOT_LOCKED),
    "unverified_boot": ({"serial_options": ChainOptions(verified_boot=False)}, {}, RejectReason.NOT_VERIFIED_BOOT),
    "serial_challenge": ({"serial_options": ChainOptions(corrupt_challenge=True)}, {}, RejectReason.CHALLENGE),
    "identity_enrolled_elsewhere": ({"enroll_hotkey": OTHER_HOTKEY}, {}, RejectReason.CHALLENGE),
    "software_level": ({"serial_options": ChainOptions(security_level=SecurityLevel.SOFTWARE)}, {},
                       RejectReason.SECURITY_LEVEL),
    "old_patch": ({"serial_options": ChainOptions(patch_level=202410)}, {}, RejectReason.PATCH_AGE),
    "imported_identity_key": ({"identity_options": ChainOptions(origin=KeyOrigin.IMPORTED)}, {},
                              RejectReason.KEY_PARAMS),
    "wrong_app_id": ({"identity_options": ChainOptions(app_package="com.example.fake")}, {}, RejectReason.APP_ID),
    "wrong_signing_digest": ({"identity_options": ChainOptions(app_signing_digest=b"\x22" * 32)}, {},
                             RejectReason.APP_ID),
    "missing_serial": ({"serial_options": ChainOptions(include_serial=False)}, {}, RejectReason.ID_FIELDS),
    "imei_present": ({"serial_options": ChainOptions(include_imei=True)}, {}, RejectReason.ID_FIELDS),
    "model_mismatch": ({"serial_options": ChainOptions(model="Pixel 9")}, {}, RejectReason.MODEL_MISMATCH),
    "announced_model_mismatch": ({}, {"announced_spec": _spec(model="Pixel 9", model_slug="pixel-9")},
                                 RejectReason.MODEL_MISMATCH),
    "announced_slug_mismatch": ({}, {"announced_spec": _spec(model_slug="pixel-8")}, RejectReason.MODEL_MISMATCH),
    "signed_by_other_key": ({"signer": ec.generate_private_key(ec.SECP256R1())}, {}, RejectReason.BUNDLE_SIG),
    "device_pub_mismatch": ({"device_pub": "cd" * 32}, {}, RejectReason.BUNDLE_SIG),
    "old_period": ({"attest_period": PERIOD - 2}, {}, RejectReason.STALE_BUNDLE),
    "future_period": ({"attest_period": PERIOD + 1}, {}, RejectReason.STALE_BUNDLE),
    "anchor_block_not_period_start": ({"anchor_block": PERIOD * 1200 + 1}, {}, RejectReason.ANCHOR),
    "anchor_hash_differs": ({}, {"anchor_hash": "ef" * 32}, RejectReason.ANCHOR),
    "anchor_read_for_other_block": ({}, {"anchor_number": 1}, RejectReason.ANCHOR),
}


@pytest.mark.parametrize("case", sorted(NEGATIVE_CASES))
def test_negative_case(case: str, factory: BundleFactory, config: VerifierConfig) -> None:
    make_kwargs, verify_kwargs, reason = NEGATIVE_CASES[case]
    verify_kwargs = dict(verify_kwargs)
    kit = factory.make(**make_kwargs)  # type: ignore[arg-type]
    anchor = kit.anchor
    if "anchor_ts" in verify_kwargs:
        anchor = replace(anchor, timestamp=verify_kwargs.pop("anchor_ts"))  # type: ignore[arg-type]
    if "anchor_hash" in verify_kwargs:
        anchor = replace(anchor, block_hash=verify_kwargs.pop("anchor_hash"))  # type: ignore[arg-type]
    if "anchor_number" in verify_kwargs:
        anchor = replace(anchor, number=verify_kwargs.pop("anchor_number"))  # type: ignore[arg-type]
    verdict = _verify(kit, config, anchor=anchor, **verify_kwargs)
    assert not verdict.ok
    assert reason in verdict.reasons, (verdict.reasons, [v.detail for v in verdict.violations])


def test_every_reason_the_module_emits_has_a_negative_test() -> None:
    covered = {reason for _, _, reason in NEGATIVE_CASES.values()}
    covered |= {RejectReason.REVOKED, RejectReason.STATUS_LIST_STALE, RejectReason.UNKNOWN_TAG,
                RejectReason.RKP_REQUIRED, RejectReason.FACTORY_FANOUT}  # tests below
    assert covered == set(RULE_REASON.values())


def test_revoked_certificate(factory: BundleFactory, config: VerifierConfig) -> None:
    kit = factory.make()
    verdict = _verify(kit, config, status_list=_revoked_status(kit))
    assert verdict.reasons == (RejectReason.REVOKED,)
    assert verdict.device_id is None  # never dedupe on facts from a rejected bundle


def test_stale_status_list_blocks_only_new_admissions(factory: BundleFactory, config: VerifierConfig) -> None:
    kit = factory.make()
    stale = empty_status(fetched_at=NOW - timedelta(hours=100))
    assert _verify(kit, config, status_list=stale).reasons == (RejectReason.STATUS_LIST_STALE,)
    assert _verify(kit, config, status_list=stale, new_admission=False).ok
    assert _verify(kit, config, status_list=StatusList.disabled_list(now=NOW - timedelta(days=400))).ok


def test_bad_chain_shapes(factory: BundleFactory, config: VerifierConfig) -> None:
    kit = factory.make()
    swapped = [kit.bundle.serial_chain[1], kit.bundle.serial_chain[0], *kit.bundle.serial_chain[2:]]
    verdict = _verify(BundleKit(kit.bundle.model_copy(update={"serial_chain": swapped}), kit.anchor,
                                kit.identity_key, kit.serial_key, kit.identity_chain, kit.serial_chain), config)
    assert RejectReason.BAD_CHAIN in verdict.reasons
    garbage = kit.bundle.model_copy(update={"identity_chain": [b64e(b"junk"), b64e(b"junk")]})
    verdict = _verify(BundleKit(garbage, kit.anchor, kit.identity_key, kit.serial_key, [], []), config)
    assert RejectReason.BAD_CHAIN in verdict.reasons and verdict.identity_spki_der is None
    assert verdict.device_id is None and verdict.facts.model is None


def test_unknown_tag_is_shadow_by_default_and_enforceable(factory: BundleFactory, sim_ca: SimCA) -> None:
    options = ChainOptions(extra_hw_tags=((900, der.encode_int(1)),))
    kit = factory.make(serial_options=options)
    shadow = _verify(kit, verifier_config(sim_ca))
    assert shadow.ok and shadow.shadow_reasons == (RejectReason.UNKNOWN_TAG,)
    enforced = _verify(kit, verifier_config(sim_ca, dev_settings(attestation_policy={"unknown_tag": "enforce"})))
    assert enforced.reasons == (RejectReason.UNKNOWN_TAG,)


@pytest.mark.parametrize(("mode", "ok", "in_shadow"), [("shadow", True, True), ("off", True, False),
                                                       ("enforce", False, False)])
def test_rule_modes(factory: BundleFactory, sim_ca: SimCA, mode: str, ok: bool, in_shadow: bool) -> None:
    config = verifier_config(sim_ca, dev_settings(attestation_policy={"locked": mode}))
    verdict = _verify(factory.make(serial_options=ChainOptions(locked=False)), config)
    assert verdict.ok is ok
    assert (RejectReason.NOT_LOCKED in verdict.shadow_reasons) is in_shadow


def test_factory_chain_on_an_rkp_model_is_shadow_by_default_and_enforceable(factory: BundleFactory,
                                                                           sim_ca: SimCA) -> None:
    keybox = ChainOptions(factory=True)
    kit = factory.make(identity_options=keybox, serial_options=keybox)
    listed = dev_settings(attestation_rkp_required_models=["pixel-8a"])
    shadow = _verify(kit, verifier_config(sim_ca, listed))
    assert shadow.ok and shadow.shadow_reasons == (RejectReason.RKP_REQUIRED,)
    assert not shadow.facts.identity_rkp and not shadow.facts.serial_rkp
    (batch,) = shadow.factory_batches  # both chains hang off the CA's one batch key
    enforced = verifier_config(sim_ca, dev_settings(attestation_rkp_required_models=["pixel-8a"],
                                                    attestation_policy={"rkp_required": "enforce"}))
    assert _verify(kit, enforced).reasons == (RejectReason.RKP_REQUIRED,)
    unlisted = _verify(kit, verifier_config(sim_ca, dev_settings(attestation_rkp_required_models=["pixel-9"])))
    assert unlisted.ok and unlisted.shadow_reasons == () and unlisted.factory_batches == (batch,)
    rkp = _verify(factory.make(), verifier_config(sim_ca, listed))
    assert rkp.ok and rkp.shadow_reasons == () and rkp.factory_batches == ()


def test_a_keybox_cannot_pass_for_an_rkp_chain(factory: BundleFactory, sim_ca: SimCA) -> None:
    """INC-DT-6: a "Droid CA2" a keybox holder signs below its batch key made the chain RKP, so rkp_required passed
    even when enforced, and the batch key was never counted."""
    forged = ChainOptions(factory=True, keybox_forgery="rkp")
    kit = factory.make(identity_options=forged, serial_options=forged)
    enforced = verifier_config(sim_ca, dev_settings(attestation_rkp_required_models=["pixel-8a"],
                                                    attestation_policy={"rkp_required": "enforce"}))
    verdict = _verify(kit, enforced)
    assert not verdict.ok and verdict.reasons == (RejectReason.RKP_REQUIRED,)
    assert verdict.shadow_reasons == (RejectReason.FACTORY_FANOUT,)  # factory_layers: longer than Google's
    assert not verdict.facts.identity_rkp and not verdict.facts.serial_rkp
    plain = ChainOptions(factory=True)
    (batch,) = _verify(factory.make(identity_options=plain, serial_options=plain), enforced).factory_batches
    assert verdict.factory_batches == (batch,)


def test_phones_behind_per_phone_cas_count_under_their_batch_key(sim_ca: SimCA) -> None:
    """INC-DT-6: a fresh CA per phone under one keybox spread the phones over many "batch keys", so the fan-out count
    never reached its limit (16 device_ids per hotkey)."""
    forged = ChainOptions(factory=True, keybox_forgery="per_phone")
    unlisted = verifier_config(sim_ca, dev_settings(attestation_rkp_required_models=[]))
    verdicts = [_verify(BundleFactory(sim_ca, device=SimDevice(serial=f"KEYBOX{i:04d}")).make(
        identity_options=forged, serial_options=forged), unlisted) for i in range(20)]
    assert all(v.ok and v.shadow_reasons == (RejectReason.FACTORY_FANOUT,) for v in verdicts)
    assert len({v.device_id for v in verdicts}) == 20
    assert len({v.factory_batches for v in verdicts}) == 1 and len(verdicts[0].factory_batches) == 1


def test_default_rkp_models_list_pixels(factory: BundleFactory, config: VerifierConfig) -> None:
    assert "pixel-8a" in config.policy.rkp_required_models
    keybox = ChainOptions(factory=True)
    verdict = _verify(factory.make(identity_options=keybox, serial_options=keybox), config)
    assert verdict.ok and verdict.shadow_reasons == (RejectReason.RKP_REQUIRED,)


def test_serial_key_provisioned_after_the_anchor_is_fresh(factory: BundleFactory, config: VerifierConfig) -> None:
    kit = factory.make(serial_now=NOW + timedelta(hours=25))  # RKP certificates issued a day after the anchor
    assert _verify(kit, config, anchor=replace(kit.anchor, timestamp=NOW)).ok


def _flip(chain: list[str], rng: random.Random) -> list[str]:
    certs = [b64d(c) for c in chain]
    index = rng.randrange(len(certs))
    cert = bytearray(certs[index])
    for _ in range(rng.choice((1, 1, 2, 3))):
        cert[rng.randrange(len(cert))] ^= rng.randrange(1, 256)
    certs[index] = bytes(cert)
    return [b64e(c) for c in certs]


def test_random_certificate_mutations_never_raise(factory: BundleFactory, config: VerifierConfig) -> None:
    kit = factory.make()
    rng = random.Random(1208)  # noqa: S311 - reproducible fuzzing, not crypto
    for _ in range(300):
        field = rng.choice(("identity_chain", "serial_chain"))
        bundle = kit.bundle.model_copy(update={field: _flip(getattr(kit.bundle, field), rng)})
        verdict = _verify(BundleKit(bundle, kit.anchor, kit.identity_key, kit.serial_key, [], []), config)
        assert not verdict.ok and verdict.reasons and verdict.device_id is None
        identity = verify_identity_chain([b64d(c) for c in bundle.identity_chain], miner_hotkey=HOTKEY,
                                         config=config)
        assert identity.ok is (field == "serial_chain")


def test_unexpected_checker_errors_reject_instead_of_raising(factory: BundleFactory, config: VerifierConfig,
                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    kit = factory.make()

    def broken(*_args: object, **_kwargs: object) -> list[object]:
        raise RuntimeError("checker bug")

    monkeypatch.setattr("spare.attestation.policy.check_app_id", broken)
    identity = verify_identity_chain(kit.identity_chain, miner_hotkey=HOTKEY, config=config)
    assert not identity.ok and identity.reasons == (RejectReason.BAD_CHAIN,) and identity.device_pub is None
    verdict = _verify(kit, config)
    assert not verdict.ok and verdict.reasons == (RejectReason.BAD_CHAIN,) and verdict.device_id is None
    monkeypatch.setattr("spare.attestation.bundle._signature_findings", broken)
    assert _verify(kit, config, identity=identity).reasons == (RejectReason.BAD_CHAIN,)


def test_sim_chains_fail_under_google_only_anchors(factory: BundleFactory, sim_ca: SimCA) -> None:
    config = VerifierConfig.from_settings(dev_settings(), TrustAnchors.google())
    verdict = _verify(factory.make(), config)
    assert RejectReason.UNTRUSTED_ROOT in verdict.reasons
    assert RejectReason.APP_ID in verdict.reasons  # the sim signing digest is only allowed with the sim root


def test_identity_key_must_be_p256(factory: BundleFactory, config: VerifierConfig) -> None:
    kit = factory.make(identity_key=ec.generate_private_key(ec.SECP384R1()))
    verdict = _verify(kit, config)
    assert RejectReason.KEY_PARAMS in verdict.reasons and RejectReason.BUNDLE_SIG in verdict.reasons


def test_naive_anchor_time_refused(factory: BundleFactory, config: VerifierConfig) -> None:
    kit = factory.make()
    with pytest.raises(ValueError):
        _verify(kit, config, anchor=replace(kit.anchor, timestamp=NOW.replace(tzinfo=None)))


def test_verifier_config_from_settings(sim_ca: SimCA) -> None:
    digest = "AB:" * 31 + "AB"
    settings = dev_settings(agent_signing_digests=[digest])
    config = verifier_config(sim_ca, settings)
    assert config.allowed_signing_digests == {b"\xab" * 32, SIM_AGENT_SIGNING_DIGEST}
    assert config.attest_period_blocks == settings.timing.attest_period_blocks
    assert config.status_list_max_age == timedelta(hours=72)
    google = VerifierConfig.from_settings(settings, TrustAnchors.google())
    assert google.allowed_signing_digests == {b"\xab" * 32}
    assert isinstance(google.policy, PolicyConfig)
    with pytest.raises(VerifierConfigError):
        parse_signing_digests(["abc"])


def test_os_version_helpers() -> None:
    assert android_release(170000) == "17" and android_release(120100) == "12.1" and android_release(None) is None
    assert sdk_for_os_version(120100) == 32 and sdk_for_os_version(90000) is None and sdk_for_os_version(None) is None


# ---------------------------------------------------------------------------------------------- nonces


def test_nonce_signature() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    identity_spki = spki(key)
    device_pub = device_pub_from_spki(identity_spki)
    nonce = "0f" * 32
    signature = key.sign(nonce_preimage(nonce, VALIDATOR_HOTKEY, device_pub), ec.ECDSA(hashes.SHA256()))
    assert verify_nonce_signature(identity_spki, nonce, VALIDATOR_HOTKEY, device_pub, signature)
    assert not verify_nonce_signature(identity_spki, nonce, OTHER_HOTKEY, device_pub, signature)
    assert not verify_nonce_signature(identity_spki, "1f" * 32, VALIDATOR_HOTKEY, device_pub, signature)
    assert not verify_nonce_signature(identity_spki, nonce, VALIDATOR_HOTKEY, "aa" * 32, signature)
    assert not verify_nonce_signature(identity_spki, "0F" * 32, VALIDATOR_HOTKEY, device_pub, signature)
    assert not verify_nonce_signature(identity_spki, nonce, VALIDATOR_HOTKEY, device_pub, b"\x30\x00")
    assert not verify_nonce_signature(b"not a key", nonce, VALIDATOR_HOTKEY, device_pub_from_spki(b"not a key"),
                                      signature)
    p384 = ec.generate_private_key(ec.SECP384R1())
    p384_pub = device_pub_from_spki(spki(p384))
    sig384 = p384.sign(nonce_preimage(nonce, VALIDATOR_HOTKEY, p384_pub), ec.ECDSA(hashes.SHA256()))
    assert not verify_nonce_signature(spki(p384), nonce, VALIDATOR_HOTKEY, p384_pub, sig384)
