"""Settings: the testnet profile, which profile each network runs, the shared attestation trust settings and the new
component fields (gateway trust file and stream origins, miner probe links, validator check-page base)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from spare.config import (
    DEFAULT_PROFILE,
    FINNEY_GENESIS,
    PROFILES,
    TESTNET_GENESIS,
    GatewayConfig,
    Network,
    NetworkMismatch,
    Profile,
    Settings,
    ValidatorConfig,
    check_chain_matches_network,
    load_settings,
)
from spare.protocol.hub import NONCES_PER_PROBE_INTERVAL
from spare.protocol.ledger import Rail

CARD = GatewayConfig(rails=[Rail.CARD])  # off dev networks the default fake rail is refused
PIN = "ab" * 32


@pytest.fixture(autouse=True)
def clean_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No stray ``.env`` and no ``SPARE_*`` variables from the shell."""
    monkeypatch.chdir(tmp_path)
    for name in list(os.environ):
        if name.startswith("SPARE_"):
            monkeypatch.delenv(name)


def test_testnet_profile() -> None:
    t = PROFILES[Profile.TESTNET]
    assert (t.ledger_period_s, t.ledger_grace_s, t.end_receipt_timeout_s, t.commit_deadline_s) == (600, 60, 15, 240)
    assert (t.settlement_periods, t.window_periods, t.attest_period_blocks) == (2, 36, 1800)
    assert (t.receipt_interval_s, t.probe_interval_s, t.probe_timeout_s, t.hidden_job_interval_s) == (30, 300, 10, 3600)
    assert (t.action_timeout_s, t.weights_interval_blocks, t.buyback_interval_periods) == (15, 360, 6)
    assert (t.demand_window_periods, t.hub_ping_s, t.lease_reconnect_grace_s) == (144, 20, 30)
    assert (t.clock_skew_tolerance_ms, t.status_list_max_age_s, t.commit_min_interval_blocks) == (5000, 72 * 3600, 1)
    # one ledger commitment per 10 minutes fits testnet's 3100 bytes per hotkey and tempo (99 blocks of 12 s)
    assert t.ledger_period_s >= 600


def test_test_profile_is_self_consistent() -> None:
    t = PROFILES[Profile.TEST]
    assert (t.ledger_grace_s, t.end_receipt_timeout_s, t.commit_deadline_s) == (0.5, 0.5, 1.4)
    assert t.commit_deadline_s > t.ledger_grace_s


@pytest.mark.parametrize("profile", list(Profile))
def test_the_gateway_checks_liveness_twice_per_probe_interval(profile: Profile) -> None:
    """K.1: the gateway's own nonces (2 per probe interval and phone) must fit a host's budget per requester."""
    t = PROFILES[profile]
    assert t.liveness_interval_s == t.probe_interval_s / 2
    assert t.probe_interval_s / t.liveness_interval_s <= NONCES_PER_PROBE_INTERVAL
    overrides = {"probe_interval_s": 4 * t.liveness_interval_s, "probe_timeout_s": t.liveness_interval_s}
    assert Settings(network=Network.MOCK, profile=profile, timing_overrides=overrides).timing  # at the budget: fine
    too_often = {**overrides, "probe_interval_s": 4.5 * t.liveness_interval_s}
    with pytest.raises(ValidationError, match="liveness_interval_s"):
        _ = Settings(network=Network.MOCK, profile=profile, timing_overrides=too_often).timing


@pytest.mark.parametrize(("network", "profile"), [
    (Network.MOCK, Profile.DEMO), (Network.LOCAL, Profile.DEMO), (Network.TEST, Profile.TESTNET),
    (Network.FINNEY, Profile.PROD)])
def test_each_network_has_a_default_profile(network: Network, profile: Profile,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    assert DEFAULT_PROFILE[network] is profile
    assert Settings(network=network, gateway=CARD).profile is profile
    monkeypatch.setenv("SPARE_NETWORK", network.value)
    monkeypatch.setenv("SPARE_GATEWAY__RAILS", '["card"]')
    assert load_settings().profile is profile


@pytest.mark.parametrize(("network", "allowed"), [
    (Network.MOCK, set(Profile)), (Network.LOCAL, set(Profile)), (Network.TEST, {Profile.TESTNET, Profile.PROD}),
    (Network.FINNEY, {Profile.PROD})])
def test_profiles_allowed_per_network(network: Network, allowed: set[Profile]) -> None:
    for profile in Profile:
        if profile in allowed:
            assert Settings(network=network, profile=profile, gateway=CARD).profile is profile
        else:
            with pytest.raises(ValidationError, match=f"profile {profile.value} is not allowed"):
                Settings(network=network, profile=profile, gateway=CARD)


def test_explicit_profile_from_the_environment_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SPARE_NETWORK", "test")
    monkeypatch.setenv("SPARE_PROFILE", "prod")
    monkeypatch.setenv("SPARE_GATEWAY__RAILS", '["card"]')
    settings = load_settings()
    assert settings.profile is Profile.PROD and settings.timing.ledger_period_s == 3600
    monkeypatch.setenv("SPARE_PROFILE", "demo")
    with pytest.raises(ValidationError, match="profile demo is not allowed on network test"):
        load_settings()


def test_attestation_trust_is_top_level(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SPARE_TRUST_ANCHORS", "google+sim")
    monkeypatch.setenv("SPARE_STATUS_LIST", "none")
    monkeypatch.setenv("SPARE_SIM_ROOT_SPKI_SHA256", PIN)
    settings = load_settings()
    assert (settings.trust_anchors, settings.status_list, settings.sim_root_spki_sha256) == ("google+sim", "none", PIN)
    assert "trust_anchors" not in ValidatorConfig.model_fields and "status_list" not in ValidatorConfig.model_fields
    for name in ("SPARE_TRUST_ANCHORS", "SPARE_STATUS_LIST", "SPARE_SIM_ROOT_SPKI_SHA256"):
        monkeypatch.delenv(name)
    defaults = Settings()
    assert defaults.trust_anchors == "google" and defaults.sim_root_spki_sha256 is None
    assert defaults.status_list == "https://android.googleapis.com/attestation/status"


@pytest.mark.parametrize(("field", "value", "problem"), [
    ("trust_anchors", "sim", "simulation trust anchors"),
    ("status_list", "none", "status list"),
    ("sim_root_spki_sha256", PIN, "sim_root_spki_sha256"),
])
@pytest.mark.parametrize("network", [Network.TEST, Network.FINNEY])
def test_dev_trust_features_are_refused_off_dev_networks(network: Network, field: str, value: str,
                                                         problem: str) -> None:
    with pytest.raises(ValidationError, match=problem):
        Settings(network=network, gateway=CARD, **{field: value})  # type: ignore[arg-type]
    Settings(network=Network.LOCAL, **{field: value})  # type: ignore[arg-type]


@pytest.mark.parametrize("pin", ["AB" * 32, "ab" * 31, "0x" + "ab" * 31, "zz" * 32])
def test_sim_root_pin_is_64_lower_case_hex(pin: str) -> None:
    with pytest.raises(ValidationError, match="sim_root_spki_sha256"):
        Settings(network=Network.MOCK, sim_root_spki_sha256=pin)


def test_gateway_trust_file_and_allowed_origins(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SPARE_GATEWAY__TRUST_FILE", str(tmp_path / "trust.json"))
    monkeypatch.setenv("SPARE_GATEWAY__ALLOWED_ORIGINS", '["http://localhost:3400","http://127.0.0.1:3400/"]')
    gateway = load_settings().gateway
    assert gateway.trust_file == tmp_path / "trust.json"
    assert gateway.allowed_origins == ["http://localhost:3400", "http://127.0.0.1:3400"]
    assert GatewayConfig().trust_file is None and GatewayConfig().allowed_origins == []
    for bad in (["localhost:3400"], ["http://localhost:3400/console"], ["ftp://x"], [""]):
        with pytest.raises(ValidationError, match="allowed_origins"):
            GatewayConfig(allowed_origins=bad)


def test_miner_validators_and_discovery(monkeypatch: pytest.MonkeyPatch) -> None:
    links = {"5FLSigC9HGRKVhB9FiEo4Y3koPsNmBmLJbpXg2mp1hXcS59Y": "ws://127.0.0.1:8721",
             "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty": "203.0.113.7:8720"}
    monkeypatch.setenv("SPARE_MINER__VALIDATORS", json.dumps(links))
    monkeypatch.setenv("SPARE_MINER__DISCOVER_VALIDATORS", "false")
    miner = load_settings().miner
    assert miner.validators == links and not miner.discover_validators
    monkeypatch.delenv("SPARE_MINER__VALIDATORS")
    monkeypatch.delenv("SPARE_MINER__DISCOVER_VALIDATORS")
    defaults = Settings().miner
    assert defaults.validators == {} and defaults.discover_validators


def test_validator_challenge_base_url_defaults_to_the_public_url() -> None:
    assert ValidatorConfig().challenge_base_url is None
    assert ValidatorConfig().effective_challenge_base_url == "http://127.0.0.1:8720/c"
    assert ValidatorConfig(public_url="https://v1.example/").effective_challenge_base_url == "https://v1.example/c"
    custom = ValidatorConfig(challenge_base_url="https://check.example/c")
    assert custom.effective_challenge_base_url == "https://check.example/c"


@pytest.mark.parametrize(("network", "genesis", "refused"), [
    (Network.MOCK, FINNEY_GENESIS, "dev network"),
    (Network.LOCAL, "0x" + TESTNET_GENESIS.upper(), "dev network"),  # a "local" endpoint that is a testnet node
    (Network.LOCAL, "c916ead137347a6ee33da9fdb69973a1c17f24d2f57f98daed7457aa76ad1f83", None),
    (Network.TEST, FINNEY_GENESIS, "expects genesis"),
    (Network.TEST, TESTNET_GENESIS, None),
    (Network.FINNEY, "ab" * 32, "expects genesis"),
    (Network.FINNEY, "0x" + FINNEY_GENESIS, None),
])
def test_the_chain_must_be_the_networks(network: Network, genesis: str, refused: str | None) -> None:
    """SEC-4: dev features follow the network label, so the label must match the chain: dev networks never run on
    Finney or testnet, and test and finney only on their own chain."""
    if refused is None:
        check_chain_matches_network(network, genesis)
    else:
        with pytest.raises(NetworkMismatch, match=refused):
            check_chain_matches_network(network, genesis)


def test_provisioning_timeout() -> None:
    assert PROFILES[Profile.PROD].provision_timeout_s == 30.0
    assert PROFILES[Profile.TEST].provision_timeout_s == 10.0  # never below 10 s
