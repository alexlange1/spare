"""Phones as seen by hosts, the gateway, validators and renters."""

from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import Field

from .common import B64, CountryCode, Hex64, Slug, WireModel


class SecurityLevel(str, Enum):
    """Where the phone's attestation keys live (from the attestation record)."""

    SOFTWARE = "software"
    TEE = "tee"
    STRONGBOX = "strongbox"


class DeviceStatus(str, Enum):
    AVAILABLE = "available"
    LEASED = "leased"
    OFFLINE = "offline"
    MAINTENANCE = "maintenance"


class ScreenInfo(WireModel):
    width: int = Field(gt=0, le=10_000)
    height: int = Field(gt=0, le=10_000)
    density_dpi: int = Field(gt=0, le=2_000)


class DeviceSpec(WireModel):
    """Technical description of a phone, as reported by the host and checked against attestation."""

    manufacturer: str = Field(max_length=64)
    brand: str = Field(max_length=64)
    model: str = Field(max_length=64)
    model_slug: Slug
    android_release: str = Field(max_length=16)
    sdk_int: int = Field(ge=21, le=100)
    os_patch_level: int = Field(ge=200001, le=299912, description="YYYYMM")
    security_level: SecurityLevel
    screen: ScreenInfo
    abi: str = Field(default="arm64-v8a", max_length=32)


class HostInfo(WireModel):
    """Facts the miner declares about where a phone runs. Validators treat these as claims."""

    country: CountryCode
    network: Literal["wifi", "ethernet", "usb"] = "wifi"


class DeviceAnnouncement(WireModel):
    """Sent by a host to the gateway when a phone comes online or changes."""

    device_pub: Hex64
    spec: DeviceSpec
    host: HostInfo
    status: DeviceStatus
    identity_chain: list[B64] = Field(min_length=1, max_length=8, description="K_id chain, DER, leaf first")


class Offer(WireModel):
    """A rentable phone as shown to renters. Carries no miner identity."""

    device_pub: Hex64
    manufacturer: str
    model: str
    model_slug: Slug
    android_release: str
    country: CountryCode
    screen: ScreenInfo
    price_uusd_per_min: int = Field(gt=0)
    status: DeviceStatus
    idle_since_ms: int | None = None
