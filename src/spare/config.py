"""Settings, timing profiles, per-component configuration and network guards.

Every process reads :class:`Settings` (environment variables prefixed ``SPARE_``, nested with ``__``,
optional ``.env``). Timing comes from a profile and can be overridden field by field. The profile defaults to
the network's (``demo`` on mock and local, ``testnet`` on test, ``prod`` on finney); finney runs only ``prod``,
testnet ``testnet`` or ``prod``, and the ``demo`` and ``test`` profiles only mock and local. Dev-only features
(the fake rail, the simulation trust root and its pin, dev key URIs, simulated phones, skipping Google's status
list) are refused unless the network is ``mock`` or ``local``. The label alone is not trusted: every process checks
the chain it connected to with :func:`check_chain_matches_network` before it does anything else.
"""

from __future__ import annotations

import os
import re
from enum import Enum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .protocol.devices import ScreenInfo, SecurityLevel
from .protocol.hub import NONCES_PER_PROBE_INTERVAL
from .protocol.jobs import CHECK_PATH_PREFIX
from .protocol.ledger import Rail


class Network(str, Enum):
    MOCK = "mock"  # fake chain (in-process ``memory://`` or the ``spare-fakechain`` server)
    LOCAL = "local"  # subtensor localnet (docker)
    TEST = "test"  # Bittensor testnet
    FINNEY = "finney"  # Bittensor mainnet


DEV_NETWORKS = frozenset({Network.MOCK, Network.LOCAL})

# Genesis hashes of the public chains (read 8 Dec 2026 with chain_getBlockHash(0)). The simulation trust
# root is refused on any chain with one of these genesis hashes, whatever the configured network says.
FINNEY_GENESIS = "2f0555cc76fc2840a25a6ea3b9637146806f1f44b090c175ffde2a7e5ab36c03"
TESTNET_GENESIS = "8f9cf856bf558a14440e75569c9e58594757048d7b3a84b5d25f6bd978263105"
KNOWN_PUBLIC_GENESIS = frozenset({FINNEY_GENESIS, TESTNET_GENESIS})


class Profile(str, Enum):
    PROD = "prod"
    TESTNET = "testnet"  # Bittensor testnet: 10-minute periods fit its 3100 commitment bytes per hotkey and tempo
    DEMO = "demo"  # localnet with 0.25 s fast blocks
    TEST = "test"  # fake chain, seconds-long periods


# The profiles each network may run, and the one it runs when ``Settings.profile`` is not set.
NETWORK_PROFILES: dict[Network, frozenset[Profile]] = {
    Network.MOCK: frozenset(Profile),
    Network.LOCAL: frozenset(Profile),
    Network.TEST: frozenset({Profile.TESTNET, Profile.PROD}),
    Network.FINNEY: frozenset({Profile.PROD}),
}
DEFAULT_PROFILE: dict[Network, Profile] = {
    Network.MOCK: Profile.DEMO,
    Network.LOCAL: Profile.DEMO,
    Network.TEST: Profile.TESTNET,
    Network.FINNEY: Profile.PROD,
}


class Timing(BaseModel):
    """All periods in one place (docs/ARCHITECTURE.md §11). Validated for internal consistency."""

    model_config = ConfigDict(frozen=True)

    ledger_period_s: float = Field(gt=0)
    ledger_grace_s: float = Field(ge=0)
    end_receipt_timeout_s: float = Field(gt=0)
    commit_deadline_s: float = Field(gt=0)
    commit_min_interval_blocks: int = Field(ge=1)
    settlement_periods: int = Field(ge=1)
    window_periods: int = Field(ge=1)
    attest_period_blocks: int = Field(ge=1)
    receipt_interval_s: float = Field(gt=0)
    probe_interval_s: float = Field(gt=0)
    probe_timeout_s: float = Field(gt=0)
    liveness_interval_s: float = Field(gt=0)  # the gateway's own nonce to each idle phone (probe interval / 2)
    hidden_job_interval_s: float = Field(gt=0)
    action_timeout_s: float = Field(gt=0)
    weights_interval_blocks: int = Field(ge=1)
    buyback_interval_periods: int = Field(ge=1)
    demand_window_periods: int = Field(ge=1)
    hub_ping_s: float = Field(gt=0)
    lease_reconnect_grace_s: float = Field(gt=0)
    clock_skew_tolerance_ms: int = Field(ge=0)
    status_list_max_age_s: float = Field(gt=0)

    @model_validator(mode="after")
    def _consistent(self) -> Timing:
        problems = []
        if self.probe_timeout_s > self.probe_interval_s:
            problems.append("probe_timeout_s must be <= probe_interval_s")
        if self.liveness_interval_s * NONCES_PER_PROBE_INTERVAL < self.probe_interval_s:
            problems.append("liveness_interval_s must be >= probe_interval_s / NONCES_PER_PROBE_INTERVAL (the "
                            "gateway's liveness nonces must fit a host's nonce budget per requester)")
        if self.ledger_grace_s < self.end_receipt_timeout_s:
            problems.append("ledger_grace_s must be >= end_receipt_timeout_s")
        if self.commit_deadline_s <= self.ledger_grace_s:
            problems.append("commit_deadline_s must be > ledger_grace_s (periods close at end + grace)")
        if self.settlement_periods * self.ledger_period_s <= self.ledger_grace_s + self.commit_deadline_s:
            problems.append("settlement must outlast grace + commit deadline")
        if self.hidden_job_interval_s < 4 * self.action_timeout_s:
            problems.append("hidden_job_interval_s must be >= 4 * action_timeout_s")
        if problems:
            raise ValueError("; ".join(problems))
        return self

    @property
    def ledger_period_ms(self) -> int:
        return int(self.ledger_period_s * 1000)

    @property
    def provision_timeout_s(self) -> float:
        """How long the gateway waits for a phone to start a session (``LeaseReady``): two action timeouts, at
        least 10 s. Miner hosts give the phone less, so a start the gateway gave up on is never left running."""
        return max(2 * self.action_timeout_s, 10.0)


PROFILES: dict[Profile, Timing] = {
    Profile.PROD: Timing(
        ledger_period_s=3600, ledger_grace_s=120, end_receipt_timeout_s=15, commit_deadline_s=600,
        commit_min_interval_blocks=1, settlement_periods=2, window_periods=24, attest_period_blocks=7200,
        receipt_interval_s=60, probe_interval_s=600, probe_timeout_s=10, liveness_interval_s=300,
        hidden_job_interval_s=86400, action_timeout_s=15, weights_interval_blocks=360, buyback_interval_periods=24,
        demand_window_periods=168, hub_ping_s=20, lease_reconnect_grace_s=30, clock_skew_tolerance_ms=5000,
        status_list_max_age_s=72 * 3600,
    ),
    # Testnet allows 3100 bytes of commitments per hotkey per tempo, so the demo profile's commitment every 60 s
    # overflows it; 10-minute periods fit with room for catch-up commitments after an outage.
    Profile.TESTNET: Timing(
        ledger_period_s=600, ledger_grace_s=60, end_receipt_timeout_s=15, commit_deadline_s=240,
        commit_min_interval_blocks=1, settlement_periods=2, window_periods=36, attest_period_blocks=1800,
        receipt_interval_s=30, probe_interval_s=300, probe_timeout_s=10, liveness_interval_s=150,
        hidden_job_interval_s=3600, action_timeout_s=15, weights_interval_blocks=360, buyback_interval_periods=6,
        demand_window_periods=144, hub_ping_s=20, lease_reconnect_grace_s=30, clock_skew_tolerance_ms=5000,
        status_list_max_age_s=72 * 3600,
    ),
    Profile.DEMO: Timing(
        ledger_period_s=60, ledger_grace_s=8, end_receipt_timeout_s=5, commit_deadline_s=20,
        commit_min_interval_blocks=1, settlement_periods=1, window_periods=10, attest_period_blocks=1200,
        receipt_interval_s=5, probe_interval_s=15, probe_timeout_s=5, liveness_interval_s=7.5,
        hidden_job_interval_s=90, action_timeout_s=8, weights_interval_blocks=120, buyback_interval_periods=5,
        demand_window_periods=20, hub_ping_s=10, lease_reconnect_grace_s=10, clock_skew_tolerance_ms=2000,
        status_list_max_age_s=72 * 3600,
    ),
    Profile.TEST: Timing(
        ledger_period_s=2, ledger_grace_s=0.5, end_receipt_timeout_s=0.5, commit_deadline_s=1.4,
        commit_min_interval_blocks=1, settlement_periods=1, window_periods=5, attest_period_blocks=40,
        receipt_interval_s=0.5, probe_interval_s=1.0, probe_timeout_s=0.5, liveness_interval_s=0.5,
        hidden_job_interval_s=20, action_timeout_s=5, weights_interval_blocks=8, buyback_interval_periods=2,
        demand_window_periods=10, hub_ping_s=2, lease_reconnect_grace_s=1.0, clock_skew_tolerance_ms=500,
        status_list_max_age_s=72 * 3600,
    ),
}


class RailEconomics(BaseModel):
    """β: share of revenue bought back and burned. κ: per-receipt ceiling multiplier.

    Invariant κ < 1: a coalition of a miner and the owner can collect at most κ × (verified burn) of usage
    reward, which is less than what it burned. κ·β < 1 also stops an outside self-renter.
    """

    model_config = ConfigDict(frozen=True)

    beta: float = Field(gt=0, le=1)
    kappa: float = Field(gt=0)

    @model_validator(mode="after")
    def _self_renting_must_lose(self) -> RailEconomics:
        if self.kappa >= 1:
            raise ValueError("kappa must be < 1 so usage reward stays below the verifiable burn")
        if self.kappa * self.beta >= 1:
            raise ValueError("kappa * beta must be < 1")
        return self


class Economics(BaseModel):
    model_config = ConfigDict(frozen=True)

    price_uusd_per_min: int = Field(default=30_000, gt=0)
    rails: dict[str, RailEconomics] = Field(
        default_factory=lambda: {
            "card": RailEconomics(beta=0.8, kappa=0.95),
            "gamma": RailEconomics(beta=1.0, kappa=0.95),
            "fake": RailEconomics(beta=0.8, kappa=0.95),
        }
    )
    u_max: float = Field(default=0.9, gt=0, le=1)
    reliability_gate: float = Field(default=0.9, ge=0, le=1)
    reliability_prior_a: float = Field(default=9.0, gt=0)
    reliability_prior_b: float = Field(default=1.0, gt=0)
    min_passes_for_usage: int = Field(default=1, ge=0)
    new_device_availability_factor: float = Field(default=0.5, ge=0, le=1)
    demand_weight_max: float = Field(default=1.5, ge=1, le=3)
    demand_min_renters: int = Field(default=3, ge=1)
    class_weight_max: float = Field(default=1.0, ge=1, le=3)
    daily_spend_cap_uusd: int = Field(default=200_000_000, gt=0)  # $200 a day per renter by default
    max_concurrent_leases: int = Field(default=10, ge=1)


class KeySpec(BaseModel):
    """Exactly one of: a dev URI (mock/local only) or an on-disk bittensor wallet."""

    model_config = ConfigDict(frozen=True)

    dev_uri: str | None = None  # e.g. //Spare/Miner/1 (hotkey) or //Alice (coldkey)
    wallet: str | None = None
    hotkey: str | None = None
    path: str | None = None

    @model_validator(mode="after")
    def _one_source(self) -> KeySpec:
        if (self.dev_uri is None) == (self.wallet is None):
            raise ValueError("set exactly one of dev_uri or wallet")
        return self


class SimPhoneSpec(BaseModel):
    """A simulated phone. All randomness derives from ``seed``, so runs are reproducible."""

    model_config = ConfigDict(frozen=True)

    index: int = Field(ge=0)
    manufacturer: str = "Google"
    brand: str = "google"
    model: str = "Pixel 8a"
    android_release: str = "16"
    sdk_int: int = 36
    patch_level: int = 202611  # YYYYMM
    screen: ScreenInfo = ScreenInfo(width=1080, height=2400, density_dpi=420)
    serial: str | None = None  # None: derived from seed+index; set equal across miners to build a clone
    root: Literal["sim", "untrusted"] = "sim"
    security_level: SecurityLevel = SecurityLevel.TEE
    locked: bool = True
    verified_boot: bool = True
    id_attestation: bool = True
    session_fail_rate: float = Field(default=0.0, ge=0, le=1)
    nonce_drop_rate: float = Field(default=0.0, ge=0, le=1)
    action_latency_ms: int = Field(default=40, ge=0)
    clock_skew_ms: int = 0
    reboot_every_s: float | None = None
    seed: int = 0


# Attested model slugs of phones that ship with remote key provisioning (Pixel 6 and later): their attestation keys
# should never be factory (keybox) keys. Feeds the attestation rule ``rkp_required`` (shadow until enforced).
DEFAULT_RKP_REQUIRED_MODELS = (
    "pixel-6", "pixel-6-pro", "pixel-6a", "pixel-7", "pixel-7-pro", "pixel-7a", "pixel-fold", "pixel-tablet",
    "pixel-8", "pixel-8-pro", "pixel-8a", "pixel-9", "pixel-9-pro", "pixel-9-pro-xl", "pixel-9-pro-fold", "pixel-9a",
    "pixel-10", "pixel-10-pro", "pixel-10-pro-xl", "pixel-10-pro-fold",
)

_ORIGIN_RE = re.compile(r"^https?://[^/?#\s]+$")
_METRICS_HELP = ("bearer token for GET /metrics, required from every client when set; unset, /metrics answers "
                 "loopback clients only")


class GatewayConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    listen: str = "127.0.0.1:8710"
    public_url: str = "http://127.0.0.1:8710"
    owner: KeySpec | None = None  # owner hotkey: commits ledger roots (coldkey not needed)
    signing_key: KeySpec | None = None  # ledger signing key (sr25519)
    buyback: KeySpec | None = None  # buyback coldkey for StakeBurn
    rails: list[Rail] = Field(default_factory=lambda: [Rail.FAKE])
    renter_pepper_file: Path | None = None
    fake_topup_max_uusd: int = Field(default=100_000_000, gt=0)  # $100 per fake top-up (dev only)
    stripe_secret_key_file: Path | None = None
    stripe_webhook_secret_file: Path | None = None
    gamma_max_links_per_account: int = Field(default=5, ge=1, description="hotkeys one account may link (gamma)")
    validator_hotkeys: list[str] = Field(default_factory=list, description="extra relay callers (dev)")
    trust_file: Path | None = Field(
        default=None, description="the owner-signed trust message (JSON message + signature); required off dev "
                                  "networks; the CLI's --trust-file overrides it")
    allowed_origins: list[str] = Field(
        default_factory=list, description="extra browser Origins allowed on the live-stream WebSocket, e.g. "
                                          "http://localhost:3400 (the origin of public_url is always allowed)")
    metrics_token: SecretStr | None = Field(default=None, description=_METRICS_HELP)

    @field_validator("allowed_origins")
    @classmethod
    def _origins(cls, origins: list[str]) -> list[str]:
        cleaned = [origin.strip().rstrip("/").lower() for origin in origins]
        bad = [origin for origin in cleaned if not _ORIGIN_RE.match(origin)]
        if bad:
            raise ValueError(f"allowed_origins must be scheme://host[:port] origins, not {bad[0]!r}")
        return cleaned


class MinerConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    key: KeySpec | None = None  # miner hotkey (+ coldkey only for registration scripts)
    country: str = "DE"
    network: Literal["wifi", "ethernet", "usb"] = "wifi"
    phones: list[str] = Field(default_factory=list, description="adb:<serial> entries")
    sim_phones: list[SimPhoneSpec] = Field(default_factory=list)
    adb_path: str = "adb"
    status_listen: str = "127.0.0.1:8730"
    public_listen: str | None = None  # btauth fallback endpoint for validators (also advertised on chain)
    public_url: str | None = None
    validators: dict[str, str] = Field(
        default_factory=dict, description="static probe links: validator hotkey (SS58) -> probe base URL "
                                          "(ws(s)://, http(s):// or host:port); the CLI's --validator adds to it")
    discover_validators: bool = Field(
        default=True, description="also dial every validator with a permit and an axon on the metagraph "
                                  "(the CLI's --no-discover turns it off)")
    plaintext_bundles: bool = Field(
        default=True, description="also send attestation bundles, whose serial chains carry the phones' serial "
                                  "numbers, on plaintext ws:// probe links and the public HTTP endpoint; false: "
                                  "only on wss:// links (validators then get them from the gateway relay)")
    metrics_token: SecretStr | None = Field(default=None, description=_METRICS_HELP)


class ValidatorConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    key: KeySpec | None = None  # validator hotkey
    listen: str = "127.0.0.1:8720"
    public_url: str = "http://127.0.0.1:8720"
    renter_api_key_file: Path | None = None
    challenge_base_url: str | None = None  # hidden-job page base URL; None: public_url + "/c"
    version_key: int = 100  # major*10000 + minor*100 + patch
    factory_fanout_max: int = Field(
        default=16, ge=1, description="device_ids one factory batch key may back under one hotkey before the "
                                      "devices get the factory_fanout shadow reason")
    metrics_token: SecretStr | None = Field(default=None, description=_METRICS_HELP)

    @property
    def effective_challenge_base_url(self) -> str:
        """Where hidden jobs open the check page: ``challenge_base_url``, else ``<public_url>/c``."""
        if self.challenge_base_url:
            return self.challenge_base_url
        return self.public_url.rstrip("/") + CHECK_PATH_PREFIX.rstrip("/")


class Settings(BaseSettings):
    """Process settings. Every field can be set as ``SPARE_<FIELD>`` (nested with ``__``)."""

    model_config = SettingsConfigDict(env_prefix="SPARE_", env_nested_delimiter="__", env_file=".env", extra="ignore")

    network: Network = Network.MOCK
    chain_endpoint: str | None = None  # mock: "memory://" or "http://127.0.0.1:8790"; local: ws://127.0.0.1:9944
    chain_archive_endpoints: list[str] = Field(default_factory=list, description="for history older than pruning")
    netuid: int = Field(default=2, ge=0)
    profile: Profile = Field(default=Profile.DEMO, description="timing profile; when unset, the network's default "
                                                               "(demo on mock/local, testnet on test, prod on finney)")
    timing_overrides: dict[str, float] = Field(default_factory=dict)
    economics: Economics = Field(default_factory=Economics)
    instance: str = Field(default="default", pattern=r"^[a-z0-9][a-z0-9-]{0,31}$")
    data_dir: Path = Path(".spare-data")
    fake_block_time_s: float = Field(default=0.25, gt=0)

    # Public identities (SS58) every component agrees on.
    owner_hotkey: str | None = None
    gateway_key: str | None = None  # ledger signing key, also named in the owner trust message
    buyback_coldkey: str | None = None  # only AddStakeBurn signed by this coldkey counts
    service_hotkey: str | None = None  # gamma spends go here; defaults to owner_hotkey
    gateway_url: str = "http://127.0.0.1:8710"

    gateway: GatewayConfig = Field(default_factory=GatewayConfig)
    miner: MinerConfig = Field(default_factory=MinerConfig)
    validator: ValidatorConfig = Field(default_factory=ValidatorConfig)

    # Attestation trust, shared by the gateway's admission and the validators.
    trust_anchors: Literal["google", "sim", "google+sim"] = "google"
    status_list: str = "https://android.googleapis.com/attestation/status"  # or file://... or "none" (dev)
    sim_root_spki_sha256: str | None = Field(
        default=None, pattern=r"^[0-9a-f]{64}$",
        description="dev only: SPKI SHA-256 (64 lower-case hex) of the simulation root that the sim trust anchors "
                    "pin; the CLI's --sim-ca-dir / --sim-root-spki override it")

    # Safety: coldkeys that must never sign anything (comma separated SS58, keep in the local .env).
    forbidden_coldkeys: str = ""

    # Attestation policy: "enforce" | "shadow" | "off" per rule name; agent release signing digests.
    attestation_policy: dict[str, str] = Field(
        default_factory=dict,
        description=("rule -> enforce|shadow|off; rules: root, chain, expiry, revocation, lost_device, status_list, "
                     "unknown_tag, security_level, locked, verified_boot, challenge, key_params, app_id, id_fields, "
                     "patch_age, model_match, bundle_sig, anchor, freshness, rkp_required, factory_layers; root, "
                     "chain, challenge and bundle_sig can only be relaxed on mock/local"),
    )
    attestation_max_patch_age_months: int = Field(default=24, ge=1)
    attestation_rkp_required_models: list[str] = Field(
        default_factory=lambda: list(DEFAULT_RKP_REQUIRED_MODELS),
        description="attested model slugs that must present RKP chains (rule rkp_required)")
    agent_signing_digests: list[str] = Field(
        default_factory=list, description="SHA-256 hex of the agent release signing certs (':' separators allowed)"
    )

    @model_validator(mode="before")
    @classmethod
    def _network_default_profile(cls, data: Any) -> Any:
        """Without an explicit profile, run the network's default one (``DEFAULT_PROFILE``)."""
        if not isinstance(data, dict) or data.get("profile") is not None:
            return data
        try:
            network = Network(data.get("network", Network.MOCK))
        except ValueError:
            return data  # the field validation reports the bad network
        return {**data, "profile": DEFAULT_PROFILE[network]}

    @model_validator(mode="after")
    def _network_guards(self) -> Settings:
        """The profile must suit the network, and dev features are refused off mock/local."""
        problems = []
        if self.profile not in NETWORK_PROFILES[self.network]:
            allowed = " or ".join(sorted(p.value for p in NETWORK_PROFILES[self.network]))
            problems.append(f"profile {self.profile.value} is not allowed on network {self.network.value} "
                            f"(use {allowed})")
        if self.network not in DEV_NETWORKS:
            problems += self._dev_feature_problems()
        if problems:
            raise ValueError("; ".join(problems))
        return self

    def _dev_feature_problems(self) -> list[str]:
        problems = []
        if Rail.FAKE in self.gateway.rails:
            problems.append("the fake rail is only allowed on mock/local")
        if self.trust_anchors != "google":
            problems.append("simulation trust anchors are only allowed on mock/local")
        if self.sim_root_spki_sha256 is not None:
            problems.append("a simulation root pin (sim_root_spki_sha256) is only allowed on mock/local")
        if self.status_list == "none":
            problems.append("skipping Google's status list is only allowed on mock/local")
        for spec in (self.gateway.owner, self.gateway.signing_key, self.gateway.buyback, self.miner.key,
                     self.validator.key):
            if spec is not None and spec.dev_uri is not None:
                problems.append("dev key URIs are only allowed on mock/local")
                break
        if self.miner.sim_phones:
            problems.append("simulated phones are only allowed on mock/local")
        return problems

    @property
    def timing(self) -> Timing:
        base = PROFILES[self.profile].model_dump()
        base.update(self.timing_overrides)
        return Timing(**base)

    @property
    def is_dev_network(self) -> bool:
        return self.network in DEV_NETWORKS

    @property
    def effective_service_hotkey(self) -> str | None:
        return self.service_hotkey or self.owner_hotkey

    def state_dir(self, component: str) -> Path:
        """Per-process state directory, e.g. ``.spare-data/validator-v2``."""
        path = self.data_dir / f"{component}-{self.instance}"
        path.mkdir(parents=True, exist_ok=True)
        return path

    def forbidden_coldkey_set(self) -> frozenset[str]:
        raw = self.forbidden_coldkeys or os.environ.get("SPARE_FORBIDDEN_COLDKEYS", "")
        return frozenset(part.strip() for part in raw.split(",") if part.strip())


def allow_sim_root(settings: Settings, genesis_hash_hex: str) -> bool:
    """The Spare simulation trust root is accepted only on dev networks whose genesis is not public."""
    genesis = genesis_hash_hex.lower().removeprefix("0x")
    return settings.is_dev_network and genesis not in KNOWN_PUBLIC_GENESIS


class NetworkMismatch(ValueError):
    """The chain a process connected to is not the network its settings name."""


_PUBLIC_GENESIS: dict[Network, str] = {Network.FINNEY: FINNEY_GENESIS, Network.TEST: TESTNET_GENESIS}


def check_chain_matches_network(network: Network, genesis_hash_hex: str) -> None:
    """Refuse a chain whose genesis does not fit ``network``: the dev networks (mock, local), whose dev features
    (fake rail, dev keys, relaxed attestation rules) follow the label, never run on Finney or testnet, and test and
    finney run only on their own chain. Every process calls it right after connecting.

    Raises:
        NetworkMismatch: the genesis belongs to another network.
    """
    genesis = genesis_hash_hex.lower().removeprefix("0x")
    expected = _PUBLIC_GENESIS.get(network)
    if expected is None and genesis in KNOWN_PUBLIC_GENESIS:
        public = next(name for name, value in _PUBLIC_GENESIS.items() if value == genesis)
        raise NetworkMismatch(f"network {network.value} is a dev network, but the chain is {public.value}")
    if expected is not None and genesis != expected:
        raise NetworkMismatch(f"network {network.value} expects genesis {expected[:16]}..., the chain has "
                              f"{genesis[:16]}...")


def load_settings(**overrides: object) -> Settings:
    """Build settings from the environment, then apply keyword overrides (used by tests and scripts)."""
    return Settings(**overrides)  # type: ignore[arg-type]
