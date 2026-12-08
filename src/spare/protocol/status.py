"""Public read-only status documents: gateway network stats and validator scores."""

from __future__ import annotations

from pydantic import Field

from .common import SS58, Hex64, WireModel


class DayMinutes(WireModel):
    day: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    minutes: int = Field(ge=0)


class LedgerHead(WireModel):
    period: int
    header_hash: Hex64
    committed: bool
    committed_block: int | None = None


class NetworkStats(WireModel):
    """``GET /v1/network/stats`` on the gateway. Supply and usage only, no scores."""

    generated_ms: int
    netuid: int
    phones_online: int = Field(ge=0)
    phones_leased: int = Field(ge=0)
    miners_online: int = Field(ge=0)
    countries: dict[str, int] = Field(default_factory=dict)
    models: dict[str, int] = Field(default_factory=dict)
    leases_24h: int = Field(ge=0)
    minutes_24h: int = Field(ge=0)
    minutes_by_day: list[DayMinutes] = Field(default_factory=list)
    price_uusd_per_min: int
    ledger_head: LedgerHead | None = None


class MinerScore(WireModel):
    uid: int
    hotkey: SS58
    verified_devices: int = Field(ge=0)
    duplicate_devices: int = Field(ge=0)
    rejected_devices: int = Field(ge=0)
    reliability: float = Field(ge=0, le=1)
    tests_passed: int = Field(ge=0)
    tests_total: int = Field(ge=0)
    uptime: float = Field(ge=0, le=1)
    usage_uusd: int
    usage_alloc_tao: float = Field(ge=0)
    availability_frac: float = Field(ge=0, le=1)
    weight: float = Field(ge=0, le=1)


class ValidatorStatus(WireModel):
    """``GET /v1/status`` on a validator."""

    generated_ms: int
    validator_hotkey: SS58
    netuid: int
    block: int
    last_weights_block: int | None = None
    window_start_period: int | None = None
    window_end_period: int | None = None
    gateway_reachable: bool
    gateway_fraud: bool
    bad_periods: list[int] = Field(default_factory=list)
    buybacks_tao: float = Field(ge=0)
    emission_tao: float = Field(ge=0)
    u_eff: float = Field(ge=0, le=1)
    miners: list[MinerScore] = Field(default_factory=list)
