"""Renter-facing REST request and response bodies (docs/ARCHITECTURE.md §7).

Errors always use :class:`ErrorBody` with the HTTP status from :data:`ERROR_STATUS`.
The live screen ``WS /v1/leases/{lease_id}/stream`` expects ``{"ticket": "<hex>"}`` as its first text
message, then sends binary JPEG frames (the hub's SPF1 header stripped) and JSON text events
``{"event": "ended", "reason": ...}``.
"""

from __future__ import annotations

from enum import Enum

from pydantic import Field

from .common import Hex64, WireModel
from .leases import Lease
from .ledger import LedgerLeaf, Rail
from .receipts import Receipt


# MCP tool names served at /mcp. Every device tool takes ``lease_id`` as its first argument, then the fields of
# the matching Action model (mobile-mcp style names for agents that already know that vocabulary).
MCP_LEASE_TOOLS: tuple[str, ...] = ("list_devices", "rent_device", "get_lease", "extend_lease", "release_device",
                                    "get_balance")
MCP_DEVICE_TOOLS: dict[str, str] = {
    "screenshot": "screenshot",
    "list_elements": "list_elements",
    "tap": "tap",
    "long_press": "long_press",
    "double_tap": "double_tap",
    "swipe": "swipe",
    "type_text": "type_text",
    "press_button": "press_button",
    "open_url": "open_url",
    "list_apps": "list_apps",
    "launch_app": "launch_app",
    "stop_app": "stop_app",
    "install_apk": "install_apk",
}  # tool name -> ActionType value
MCP_TOOLS: tuple[str, ...] = MCP_LEASE_TOOLS + tuple(MCP_DEVICE_TOOLS)


class ErrorCode(str, Enum):
    UNAUTHORIZED = "unauthorized"
    FORBIDDEN = "forbidden"
    INSUFFICIENT_FUNDS = "insufficient_funds"
    NO_DEVICE_AVAILABLE = "no_device_available"
    LEASE_NOT_FOUND = "lease_not_found"
    LEASE_NOT_ACTIVE = "lease_not_active"
    RATE_LIMITED = "rate_limited"
    DEVICE_LOST = "device_lost"
    ACTION_TIMEOUT = "action_timeout"
    INVALID_REQUEST = "invalid_request"
    RAIL_DISABLED = "rail_disabled"
    INTERNAL = "internal"


ERROR_STATUS: dict[ErrorCode, int] = {
    ErrorCode.UNAUTHORIZED: 401,
    ErrorCode.FORBIDDEN: 403,
    ErrorCode.INSUFFICIENT_FUNDS: 402,
    ErrorCode.NO_DEVICE_AVAILABLE: 409,
    ErrorCode.LEASE_NOT_FOUND: 404,
    ErrorCode.LEASE_NOT_ACTIVE: 409,
    ErrorCode.RATE_LIMITED: 429,
    ErrorCode.DEVICE_LOST: 410,
    ErrorCode.ACTION_TIMEOUT: 504,
    ErrorCode.INVALID_REQUEST: 422,
    ErrorCode.RAIL_DISABLED: 400,
    ErrorCode.INTERNAL: 500,
}


class ErrorBody(WireModel):
    error: ErrorCode
    message: str = Field(max_length=500)


class AccountCreated(WireModel):
    account_id: str = Field(pattern=r"^acct_[0-9a-f]{16}$")
    api_key: str = Field(pattern=r"^spk_[0-9a-f]{40}$", description="shown once, stored hashed")


class Balance(WireModel):
    balance_uusd: int
    reserved_uusd: int = Field(ge=0)
    available_uusd: int
    daily_spend_cap_uusd: int = Field(ge=0)


class TopupCreate(WireModel):
    rail: Rail
    amount_uusd: int = Field(gt=0, le=10_000 * 1_000_000)


class TopupStatus(str, Enum):
    PENDING = "pending"
    CREDITED = "credited"
    FAILED = "failed"


class Topup(WireModel):
    topup_id: str = Field(pattern=r"^tu_[0-9a-f]{16}$")
    rail: Rail
    status: TopupStatus
    amount_uusd: int
    credited_uusd: int = Field(ge=0)
    checkout_url: str | None = None


class ViewTicket(WireModel):
    ticket: Hex64
    expires_ms: int


class LeaseClosed(WireModel):
    """Returned by ``DELETE /v1/leases/{id}`` and by ``GET`` after the lease ended. Lets any renter (and
    every validator running hidden jobs) check its own leaf in the public period file byte for byte."""

    lease: Lease
    leaf: LedgerLeaf | None = Field(default=None, description="None only if the lease never started")
    receipts: list[Receipt] = Field(default_factory=list)
