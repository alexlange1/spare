from __future__ import annotations

from datetime import UTC, datetime

import pytest
from hypothesis import given
from hypothesis import strategies as st

from spare.attestation.policy import (
    CORE_RULES,
    DEFAULT_MODES,
    RULE_REASON,
    Mode,
    PolicyConfig,
    PolicyConfigError,
    Rule,
    Violation,
    evaluate,
    patch_age_months,
)
from spare.config import Network, Settings
from spare.protocol.status import RejectReason


def test_every_rule_maps_to_a_reason_and_defaults() -> None:
    assert set(RULE_REASON) == set(Rule)
    shadow = {Rule.UNKNOWN_TAG, Rule.RKP_REQUIRED, Rule.FACTORY_LAYERS}
    assert {rule for rule, mode in DEFAULT_MODES.items() if mode is Mode.SHADOW} == shadow
    assert all(mode is Mode.ENFORCE for rule, mode in DEFAULT_MODES.items() if rule not in shadow)


def test_the_challenge_rule_cannot_be_relaxed_on_public_networks() -> None:
    """SEC2-2: the enrollment challenge binds K_id to one hotkey, so ownership of a device_pub rests on it."""
    assert CORE_RULES == {Rule.ROOT, Rule.CHAIN, Rule.CHALLENGE, Rule.BUNDLE_SIG}
    for mode in ("shadow", "off"):
        with pytest.raises(PolicyConfigError, match="mock/local"):
            PolicyConfig.from_mapping({"challenge": mode}, dev_network=False)
        relaxed = Settings.model_construct(network=Network.FINNEY, attestation_policy={"challenge": mode})
        with pytest.raises(PolicyConfigError):
            PolicyConfig.from_settings(relaxed)


def test_rkp_required_models_from_settings() -> None:
    assert "pixel-9" in PolicyConfig.from_settings(Settings(network=Network.MOCK)).rkp_required_models
    custom = Settings(network=Network.MOCK, attestation_rkp_required_models=["fairphone-5"])
    assert PolicyConfig.from_settings(custom).rkp_required_models == {"fairphone-5"}
    assert PolicyConfig().rkp_required_models == frozenset()


def test_from_settings_parses_modes() -> None:
    settings = Settings.model_construct(network=Network.FINNEY,
                                        attestation_policy={"patch_age": "shadow", "Locked": " OFF "})
    config = PolicyConfig.from_settings(settings)
    assert config.mode(Rule.PATCH_AGE) is Mode.SHADOW and config.mode(Rule.LOCKED) is Mode.OFF
    assert config.mode(Rule.ROOT) is Mode.ENFORCE and config.max_patch_age_months == 24


@pytest.mark.parametrize(("raw", "match"), [({"pach_age": "shadow"}, "unknown attestation policy rule"),
                                            ({"patch_age": "maybe"}, "unknown mode")])
def test_typos_are_errors(raw: dict[str, str], match: str) -> None:
    with pytest.raises(PolicyConfigError, match=match):
        PolicyConfig.from_mapping(raw, dev_network=True)


@pytest.mark.parametrize("rule", sorted(CORE_RULES, key=lambda r: r.value))
def test_core_rules_only_relaxed_on_dev_networks(rule: Rule) -> None:
    with pytest.raises(PolicyConfigError, match="mock/local"):
        PolicyConfig.from_mapping({rule.value: "shadow"}, dev_network=False)
    assert PolicyConfig.from_mapping({rule.value: "off"}, dev_network=True).mode(rule) is Mode.OFF
    assert PolicyConfig.from_mapping({rule.value: "enforce"}, dev_network=False).mode(rule) is Mode.ENFORCE


def test_from_settings_reads_max_patch_age() -> None:
    settings = Settings.model_construct(network=Network.MOCK, attestation_max_patch_age_months=6)
    assert PolicyConfig.from_settings(settings).max_patch_age_months == 6
    assert PolicyConfig.from_settings(Settings(network=Network.MOCK)).max_patch_age_months == 24
    with pytest.raises(PolicyConfigError):
        PolicyConfig.from_settings(Settings.model_construct(network=Network.MOCK, attestation_max_patch_age_months=0))


def test_max_patch_age_must_be_positive() -> None:
    with pytest.raises(PolicyConfigError):
        PolicyConfig.from_mapping({}, dev_network=True, max_patch_age_months=0)


def test_evaluate_modes_dedupe_and_fatal() -> None:
    config = PolicyConfig.from_mapping({"locked": "shadow", "verified_boot": "off", "chain": "off"},
                                       dev_network=True)
    result = evaluate([
        Violation(Rule.LOCKED, "a"), Violation(Rule.VERIFIED_BOOT, "b"), Violation(Rule.CHALLENGE, "c"),
        Violation(Rule.CHALLENGE, "d"), Violation(Rule.UNKNOWN_TAG, "e"),
        Violation(Rule.CHAIN, "unparseable", fatal=True), Violation(Rule.CHAIN, "relaxed")], config)
    assert not result.ok
    assert result.reasons == (RejectReason.CHALLENGE, RejectReason.BAD_CHAIN)
    assert result.shadow_reasons == (RejectReason.NOT_LOCKED, RejectReason.UNKNOWN_TAG)
    assert [v.detail for v in result.violations] == ["a", "c", "d", "e", "unparseable"]


def test_shadow_reason_suppressed_when_also_enforced() -> None:
    config = PolicyConfig.from_mapping({"lost_device": "shadow"}, dev_network=True)
    result = evaluate([Violation(Rule.LOST_DEVICE, "x"), Violation(Rule.REVOCATION, "y")], config)
    assert result.reasons == (RejectReason.REVOKED,) and result.shadow_reasons == ()


def test_empty_is_ok() -> None:
    result = evaluate([], PolicyConfig())
    assert result.ok and result.reasons == () and result.shadow_reasons == ()


def test_patch_age_months() -> None:
    as_of = datetime(2026, 12, 8, tzinfo=UTC)
    assert patch_age_months(202612, as_of) == 0
    assert patch_age_months(202412, as_of) == 24
    assert patch_age_months(202411, as_of) == 25
    assert patch_age_months(202613, as_of) is None
    assert patch_age_months(20261105, as_of) is None


@given(st.lists(st.tuples(st.sampled_from(list(Rule)), st.booleans()), max_size=20),
       st.dictionaries(st.sampled_from(list(Rule)), st.sampled_from(list(Mode)), max_size=8))
def test_evaluate_properties(found: list[tuple[Rule, bool]], modes: dict[Rule, Mode]) -> None:
    config = PolicyConfig.from_mapping({r.value: m.value for r, m in modes.items()}, dev_network=True)
    violations = [Violation(rule, "x", fatal=fatal) for rule, fatal in found]
    result = evaluate(violations, config)
    expected = {RULE_REASON[r] for r, fatal in found if fatal or config.mode(r) is Mode.ENFORCE}
    assert set(result.reasons) == expected and result.ok == (not expected)
    assert not set(result.shadow_reasons) & set(result.reasons)
    assert len(result.reasons) == len(set(result.reasons))
