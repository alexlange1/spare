from __future__ import annotations

import pytest

from spare.attestation.bundle import VerifierConfig
from spare.attestation.simca import SimCA

from .helpers import SIM_SEED, BundleFactory, verifier_config


@pytest.fixture(scope="session")
def sim_ca() -> SimCA:
    return SimCA.from_seed(SIM_SEED)


@pytest.fixture(scope="session")
def config(sim_ca: SimCA) -> VerifierConfig:
    return verifier_config(sim_ca)


@pytest.fixture
def factory(sim_ca: SimCA) -> BundleFactory:
    return BundleFactory(sim_ca)
