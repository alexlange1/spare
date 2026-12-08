"""Renter-facing REST request and response bodies (docs/ARCHITECTURE.md §7), and the MCP tool results.

Errors always use :class:`ErrorBody` with the HTTP status from :data:`ERROR_STATUS`.
The live screen ``WS /v1/leases/{lease_id}/stream`` expects ``{"ticket": "<hex>"}`` as its first text
message, then sends binary JPEG frames (the hub's SPF1 header stripped) and JSON text events
``{"event": "ended", "reason": ...}``.

Gamma rail: a renter links a hotkey to its account by signing (sr25519, UTF-8) the challenge
``spare-link:v1:<account_id>:<nonce>:<expires_ms>`` from ``POST /v1/rails/gamma/challenge`` (:class:`GammaChallenge`)
and sending it to ``POST /v1/rails/gamma/link`` (:class:`GammaLinkRequest` -> :class:`GammaLink`).
"""

from __future__ import annotations

from enum import Enum

from pydantic import Field

from .common import SS58, Hex64, SigHex, WireModel
from .devices import Offer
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
    DEVICE_LOST = "device_lost"  # the phone (or its host) is not connected
    DEVICE_REFUSED = "device_refused"  # the phone was reached but refused or failed to sign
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
    ErrorCode.DEVICE_REFUSED: 502,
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


# ---- gamma rail: hotkey linking ----------------------------------------------------------------

LINK_PREFIX = "spare-link:v1"


def link_message(account_id: str, nonce: str, expires_ms: int) -> str:
    """The challenge a renter signs with the hotkey it links (``spare-link:v1:<account>:<nonce>:<expires_ms>``)."""
    return f"{LINK_PREFIX}:{account_id}:{nonce}:{expires_ms}"


class GammaChallenge(WireModel):
    """``POST /v1/rails/gamma/challenge``: sign ``challenge`` (UTF-8 bytes) with the hotkey to link."""

    challenge: str = Field(description="spare-link:v1:<account_id>:<nonce>:<expires_ms>")
    expires_ms: int


class GammaLinkRequest(WireModel):
    """``POST /v1/rails/gamma/link``: the challenge signed by the hotkey to link."""

    hotkey: SS58
    challenge: str = Field(max_length=200)
    signature: SigHex = Field(description="sr25519 signature over the challenge, hex")


class GammaLink(WireModel):
    """A hotkey linked to the account: its gamma spends at ``service_hotkey`` on ``netuid`` are credited."""

    hotkey: SS58
    linked_ms: int
    service_hotkey: SS58
    netuid: int


# ---- MCP tool results (structured content) ----------------------------------------------------


class DeviceList(WireModel):
    """Result of the MCP tool ``list_devices``."""

    devices: list[Offer]


class LeaseResult(WireModel):
    """Result of the MCP tools ``rent_device`` and ``extend_lease``: the lease and a cost footer."""

    lease: Lease
    footer: str
