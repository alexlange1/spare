from __future__ import annotations

import copy
import pickle

import pytest

from spare.attestation.roots import (
    GOOGLE_EC_ROOT_SPKI_SHA256,
    GOOGLE_ROOT_PINS,
    GOOGLE_RSA_ROOT_SPKI_SHA256,
    SIM_ROOT_LABEL,
    TrustAnchorError,
    TrustAnchors,
)
from spare.attestation.simca import SimCA
from spare.config import FINNEY_GENESIS, TESTNET_GENESIS, Network, Settings

from .helpers import DEV_GENESIS, dev_settings


def test_google_pins_match_the_brief() -> None:
    assert set(GOOGLE_ROOT_PINS) == {
        "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae",
        "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec",
    }
    anchors = TrustAnchors.google()
    assert anchors.mode == "google" and set(anchors.pins) == {GOOGLE_RSA_ROOT_SPKI_SHA256, GOOGLE_EC_ROOT_SPKI_SHA256}
    assert not anchors.includes_sim_root


@pytest.mark.parametrize(("mode", "google", "sim"), [("sim", False, True), ("google+sim", True, True)])
def test_sim_modes_on_dev_chain(sim_ca: SimCA, mode: str, google: bool, sim: bool) -> None:
    settings = Settings(network=Network.LOCAL, trust_anchors=mode)  # type: ignore[arg-type]
    anchors = TrustAnchors.from_settings(settings, "0x" + DEV_GENESIS, sim_root_spki_sha256=sim_ca.root_spki_sha256)
    assert anchors.includes_sim_root is sim
    assert (GOOGLE_RSA_ROOT_SPKI_SHA256 in anchors.pins) is google
    assert anchors.label_for(sim_ca.root_cert) == SIM_ROOT_LABEL


def test_sim_root_pin_comes_from_settings_unless_overridden(sim_ca: SimCA) -> None:
    other = SimCA.from_seed(b"spare-roots-override")
    settings = Settings(network=Network.MOCK, trust_anchors="sim", sim_root_spki_sha256=sim_ca.root_spki_sha256)
    anchors = TrustAnchors.from_settings(settings, DEV_GENESIS)
    assert anchors.label_for(sim_ca.root_cert) == SIM_ROOT_LABEL
    overridden = TrustAnchors.from_settings(settings, DEV_GENESIS, sim_root_spki_sha256=other.root_spki_sha256)
    assert overridden.label_for(other.root_cert) == SIM_ROOT_LABEL and overridden.label_for(sim_ca.root_cert) is None
    with pytest.raises(TrustAnchorError, match="SPKI"):
        TrustAnchors.from_settings(Settings(network=Network.MOCK, trust_anchors="sim"), DEV_GENESIS)


@pytest.mark.parametrize("network", [Network.FINNEY, Network.TEST])
def test_sim_root_pin_is_a_dev_feature(sim_ca: SimCA, network: Network) -> None:
    with pytest.raises(ValueError, match="sim_root_spki_sha256"):
        Settings(network=network, gateway={"rails": ["card"]}, sim_root_spki_sha256=sim_ca.root_spki_sha256)
    with pytest.raises(ValueError, match="sim_root_spki_sha256"):
        Settings(network=Network.MOCK, sim_root_spki_sha256="AB" * 32)  # 64 lower-case hex only


def test_google_mode_ignores_sim_root(sim_ca: SimCA) -> None:
    settings = Settings(network=Network.MOCK)
    anchors = TrustAnchors.from_settings(settings, FINNEY_GENESIS, sim_root_spki_sha256=sim_ca.root_spki_sha256)
    assert not anchors.includes_sim_root and anchors.label_for(sim_ca.root_cert) is None


@pytest.mark.parametrize("genesis", [FINNEY_GENESIS, TESTNET_GENESIS, "0x" + FINNEY_GENESIS.upper()])
def test_sim_root_refused_on_public_genesis_even_on_dev_network(sim_ca: SimCA, genesis: str) -> None:
    with pytest.raises(TrustAnchorError, match="refused"):
        TrustAnchors.from_settings(dev_settings(), genesis, sim_root_spki_sha256=sim_ca.root_spki_sha256)


@pytest.mark.parametrize("network", [Network.FINNEY, Network.TEST])
def test_sim_root_refused_on_public_network_even_if_settings_validation_is_bypassed(
        sim_ca: SimCA, network: Network) -> None:
    settings = Settings.model_construct(network=network, trust_anchors="google+sim")
    with pytest.raises(TrustAnchorError):
        TrustAnchors.from_settings(settings, DEV_GENESIS, sim_root_spki_sha256=sim_ca.root_spki_sha256)


def test_public_network_settings_refuse_sim_anchors_outright() -> None:
    with pytest.raises(ValueError, match="simulation trust anchors"):
        Settings(network=Network.FINNEY, trust_anchors="sim")


@pytest.mark.parametrize("spki", [None, "xyz", "AB" * 32, GOOGLE_RSA_ROOT_SPKI_SHA256])
def test_sim_root_pin_must_be_valid_and_distinct(spki: str | None) -> None:
    with pytest.raises(TrustAnchorError):
        TrustAnchors.from_settings(dev_settings(), DEV_GENESIS, sim_root_spki_sha256=spki)


def test_anchors_cannot_be_built_or_changed_around_the_factories(sim_ca: SimCA) -> None:
    with pytest.raises(TrustAnchorError):
        TrustAnchors({sim_ca.root_spki_sha256: SIM_ROOT_LABEL}, "sim", object())
    anchors = TrustAnchors.google()
    with pytest.raises(AttributeError):
        anchors._pins = {sim_ca.root_spki_sha256: SIM_ROOT_LABEL}  # type: ignore[misc]
    with pytest.raises(TypeError):
        anchors.pins[sim_ca.root_spki_sha256] = SIM_ROOT_LABEL  # type: ignore[index]
    with pytest.raises(TypeError):
        copy.copy(anchors)
    with pytest.raises(TypeError):
        pickle.dumps(anchors)
    assert "google" in repr(anchors)
