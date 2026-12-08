"""CLI settings, the off-dev trust file and key loading (no chain, no server)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from spare.attestation.simca import SimCA
from spare.config import GatewayConfig, KeySpec, Network, Profile, Settings
from spare.gateway.keys import GatewayConfigError, load_keys, load_pepper
from spare.gateway.main import build_settings, main, parse_args, sim_root, split_listen
from spare.gateway.trust import build_trust
from spare.protocol.ledger import Rail
from spare.protocol.trust import parse_trust_message, trust_message

DEV_KEYS = GatewayConfig(owner=KeySpec(dev_uri="//Spare/Owner"), signing_key=KeySpec(dev_uri="//Spare/GatewayKey"),
                         buyback=KeySpec(dev_uri="//Spare/Buyback"))


def test_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)  # no stray .env
    for name in ("SPARE_SIM_ROOT_SPKI_SHA256", "SPARE_GATEWAY__TRUST_FILE", "SPARE_PROFILE", "SPARE_NETWORK"):
        monkeypatch.delenv(name, raising=False)
    args = parse_args(["--profile", "test", "--network", "mock", "--listen", "0.0.0.0:9123"])
    settings = build_settings(args)
    assert settings.profile is Profile.TEST and settings.network is Network.MOCK
    assert settings.gateway.listen == "0.0.0.0:9123" and settings.sim_root_spki_sha256 is None
    assert split_listen("[::1]:8710") == ("::1", 8710)
    with pytest.raises(ValueError):
        split_listen("localhost")
    ca = SimCA.from_seed(b"cli-test-seed")
    ca.save(tmp_path / "simca")
    assert sim_root(parse_args(["--sim-ca-dir", str(tmp_path / "simca")])) == ca.root_spki_sha256
    assert sim_root(parse_args(["--sim-root-spki", "AB" * 32])) == "ab" * 32
    assert sim_root(parse_args([])) is None  # the pin then comes from SPARE_SIM_ROOT_SPKI_SHA256
    # Off dev networks the default fake rail is refused before anything starts.
    assert main(["--network", "test"]) == 2
    # testnet runs the testnet profile (by default) or prod; never demo or test
    assert main(["--network", "test", "--profile", "demo"]) == 2
    assert parse_args(["--profile", "testnet"]).profile == "testnet"


def test_cli_and_env_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    ca = SimCA.from_seed(b"cli-test-seed")
    ca.save(tmp_path / "simca")
    env_pin = SimCA.from_seed(b"env-pin-seed").root_spki_sha256
    monkeypatch.setenv("SPARE_NETWORK", "mock")
    monkeypatch.setenv("SPARE_SIM_ROOT_SPKI_SHA256", env_pin)
    monkeypatch.setenv("SPARE_GATEWAY__TRUST_FILE", str(tmp_path / "env-trust.json"))
    monkeypatch.setenv("SPARE_GATEWAY__ALLOWED_ORIGINS", '["http://localhost:3400","http://127.0.0.1:3400"]')
    from_env = build_settings(parse_args([]))
    assert from_env.sim_root_spki_sha256 == env_pin and from_env.profile is Profile.DEMO
    assert from_env.gateway.trust_file == tmp_path / "env-trust.json"
    assert from_env.gateway.allowed_origins == ["http://localhost:3400", "http://127.0.0.1:3400"]
    cli = build_settings(parse_args(["--sim-ca-dir", str(tmp_path / "simca"), "--trust-file", "cli-trust.json"]))
    assert cli.sim_root_spki_sha256 == ca.root_spki_sha256 and cli.gateway.trust_file == Path("cli-trust.json")
    assert cli.gateway.allowed_origins == from_env.gateway.allowed_origins
    with pytest.raises(ValueError, match="sim_root_spki_sha256"):  # a pin is a dev feature
        build_settings(parse_args(["--network", "test", "--profile", "testnet"]))


def test_trust_file_off_dev_networks(tmp_path: Path) -> None:
    dev = Settings(network=Network.MOCK, gateway=DEV_KEYS)
    keys = load_keys(dev)
    owner_coldkey = keys.owner.coldkey  # stands in for the owner's offline coldkey
    testnet = Settings(network=Network.TEST, gateway=GatewayConfig(rails=[Rail.CARD]))
    message = trust_message(keys.gateway_key, keys.buyback_coldkey or "", 3)
    trust_file = tmp_path / "trust.json"
    trust_file.write_text(json.dumps({"message": message, "signature": owner_coldkey.sign(message.encode()).hex(),
                                      "owner_coldkey": keys.owner.coldkey_ss58}))
    trust = build_trust(testnet, keys, trust_file)
    assert trust.revision == 3 and parse_trust_message(trust.message) == (keys.gateway_key, keys.buyback_coldkey, 3)
    other = trust_message(keys.owner_hotkey, keys.buyback_coldkey or "", 3)
    trust_file.write_text(json.dumps({"message": other, "signature": owner_coldkey.sign(other.encode()).hex()}))
    with pytest.raises(GatewayConfigError, match="another gateway key"):
        build_trust(testnet, keys, trust_file)
    trust_file.write_text(json.dumps({"message": message, "signature": "00" * 64,
                                      "owner_coldkey": keys.owner.coldkey_ss58}))
    with pytest.raises(GatewayConfigError, match="does not verify"):
        build_trust(testnet, keys, trust_file)
    assert parse_trust_message("spare-trust:nope") is None


def test_pepper_file_and_dev_pepper(tmp_path: Path) -> None:
    dev = Settings(network=Network.MOCK, gateway=DEV_KEYS)
    first = load_pepper(dev, tmp_path)
    assert len(first) == 32 and load_pepper(dev, tmp_path) == first  # created once, then reused
    assert (tmp_path / "renter_pepper").stat().st_mode & 0o777 == 0o600
    (tmp_path / "pepper.hex").write_text("cd" * 32)
    with_file = Settings(network=Network.TEST, gateway=GatewayConfig(rails=[Rail.CARD],
                                                                     renter_pepper_file=tmp_path / "pepper.hex"))
    assert load_pepper(with_file, tmp_path) == bytes.fromhex("cd" * 32)
    (tmp_path / "short").write_text("abc")
    short = Settings(network=Network.MOCK, gateway=GatewayConfig(renter_pepper_file=tmp_path / "short"))
    with pytest.raises(GatewayConfigError, match="at least"):
        load_pepper(short, tmp_path)
