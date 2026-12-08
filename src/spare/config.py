"""Settings, timing profiles and network guards.

Every component reads :class:`Settings` (environment variables prefixed ``SPARE_``, optional ``.env``).
Timing comes from a profile (``prod``, ``demo``, ``test``) and can be overridden field by field.
"""

from __future__ import annotations

import os
from enum import Enum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Network(str, Enum):
    MOCK = "mock"  # in-memory fake chain
    LOCAL = "local"  # subtensor localnet (docker)
    TEST = "test"  # Bittensor testnet
    FINNEY = "finney"  # Bittensor mainnet


DEV_NETWORKS = frozenset({Network.MOCK, Network.LOCAL})


class Profile(str, Enum):
    PROD = "prod"
    DEMO = "demo"
    TEST = "test"


class Timing(BaseModel):
    """All periods in one place (docs/ARCHITECTURE.md §11)."""

    model_config = ConfigDict(frozen=True)

    ledger_period_s: float = Field(gt=0)
    ledger_grace_s: float = Field(ge=0)
    settlement_periods: int = Field(ge=0)
    window_periods: int = Field(ge=1)
    attest_period_blocks: int = Field(ge=1)
    receipt_interval_s: float = Field(gt=0)
    probe_interval_s: float = Field(gt=0)
    probe_timeout_s: float = Field(gt=0)
    hidden_job_interval_s: float = Field(gt=0)
    action_timeout_s: float = Field(gt=0)
    weights_interval_blocks: int = Field(ge=1)
    buyback_interval_periods: int = Field(ge=1)
    demand_window_periods: int = Field(ge=1)
    hub_ping_s: float = Field(gt=0)
    status_list_max_age_s: float = Field(gt=0)

    @property
    def ledger_period_ms(self) -> int:
        return int(self.ledger_period_s * 1000)


PROFILES: dict[Profile, Timing] = {
    Profile.PROD: Timing(
        ledger_period_s=3600,
        ledger_grace_s=120,
        settlement_periods=2,
        window_periods=24,
        attest_period_blocks=7200,
        receipt_interval_s=60,
        probe_interval_s=600,
        probe_timeout_s=10,
        hidden_job_interval_s=86400,
        action_timeout_s=15,
        weights_interval_blocks=360,
        buyback_interval_periods=24,
        demand_window_periods=168,
        hub_ping_s=20,
        status_list_max_age_s=72 * 3600,
    ),
    Profile.DEMO: Timing(
        ledger_period_s=60,
        ledger_grace_s=5,
        settlement_periods=1,
        window_periods=10,
        attest_period_blocks=1200,
        receipt_interval_s=5,
        probe_interval_s=15,
        probe_timeout_s=5,
        hidden_job_interval_s=60,
        action_timeout_s=8,
        weights_interval_blocks=100,
        buyback_interval_periods=5,
        demand_window_periods=20,
        hub_ping_s=10,
        status_list_max_age_s=72 * 3600,
    ),
    Profile.TEST: Timing(
        ledger_period_s=2,
        ledger_grace_s=0.2,
        settlement_periods=1,
        window_periods=5,
        attest_period_blocks=20,
        receipt_interval_s=0.5,
        probe_interval_s=0.5,
        probe_timeout_s=2,
        hidden_job_interval_s=1,
        action_timeout_s=5,
        weights_interval_blocks=5,
        buyback_interval_periods=2,
        demand_window_periods=10,
        hub_ping_s=2,
        status_list_max_age_s=72 * 3600,
    ),
}


class RailEconomics(BaseModel):
    """β: share of revenue bought back. κ: per-receipt ceiling multiplier. Invariant: κ·β < 1."""

    model_config = ConfigDict(frozen=True)

    beta: float = Field(gt=0, le=1)
    kappa: float = Field(gt=0)

    @model_validator(mode="after")
    def _self_renting_must_lose(self) -> RailEconomics:
        if self.kappa * self.beta >= 1:
            raise ValueError("kappa * beta must be < 1 so self-renting always loses money")
        return self


class Economics(BaseModel):
    model_config = ConfigDict(frozen=True)

    price_uusd_per_min: int = Field(default=30_000, gt=0)
    rails: dict[str, RailEconomics] = Field(
        default_factory=lambda: {
            "card": RailEconomics(beta=0.8, kappa=1.2),
            "gamma": RailEconomics(beta=1.0, kappa=0.95),
            "fake": RailEconomics(beta=0.8, kappa=1.2),
        }
    )
    u_max: float = Field(default=0.9, gt=0, le=1)
    reliability_gate: float = Field(default=0.9, ge=0, le=1)
    reliability_prior_a: float = Field(default=9.0, gt=0)
    reliability_prior_b: float = Field(default=1.0, gt=0)
    demand_weight_max: float = Field(default=1.5, ge=1, le=3)
    class_weight_max: float = Field(default=1.5, ge=1, le=3)
    eligibility_floor: float = Field(default=0.0, ge=0, le=0.01)


class Settings(BaseSettings):
    """Process settings. Every field can be set as ``SPARE_<FIELD>`` (nested with ``__``)."""

    model_config = SettingsConfigDict(env_prefix="SPARE_", env_nested_delimiter="__", env_file=".env", extra="ignore")

    network: Network = Network.MOCK
    chain_endpoint: str | None = None
    netuid: int = Field(default=2, ge=0)
    profile: Profile = Profile.DEMO
    timing_overrides: dict[str, float] = Field(default_factory=dict)
    economics: Economics = Field(default_factory=Economics)

    # Where components find each other.
    gateway_url: str = "http://127.0.0.1:8710"
    gateway_hotkey: str | None = None  # SS58 of the owner hotkey the gateway runs as
    validator_status_url: str = "http://127.0.0.1:8720"

    # Data directory for SQLite files and caches.
    data_dir: Path = Path(".spare-data")

    # Safety: coldkeys that must never sign anything (comma separated SS58, keep in the local .env).
    forbidden_coldkeys: str = ""

    # Attestation policy: "enforce" | "shadow" | "off" per rule name.
    attestation_policy: dict[str, str] = Field(default_factory=dict)
    agent_signing_digests: list[str] = Field(
        default_factory=list, description="sha256 hex of the Spare agent release signing certificates"
    )

    @property
    def timing(self) -> Timing:
        base = PROFILES[self.profile].model_dump()
        base.update(self.timing_overrides)
        return Timing(**base)

    @property
    def is_dev_network(self) -> bool:
        return self.network in DEV_NETWORKS

    def forbidden_coldkey_set(self) -> frozenset[str]:
        raw = self.forbidden_coldkeys or os.environ.get("SPARE_FORBIDDEN_COLDKEYS", "")
        return frozenset(part.strip() for part in raw.split(",") if part.strip())


def load_settings(**overrides: object) -> Settings:
    """Build settings from the environment, then apply keyword overrides (used by tests and scripts)."""
    return Settings(**overrides)  # type: ignore[arg-type]
