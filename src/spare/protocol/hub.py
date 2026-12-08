"""Miner host <-> gateway hub messages (D8).

The host dials ``WS /v1/hub`` and authenticates the HTTP upgrade request with btauth (method ``GET``,
path ``/v1/hub``, empty body, receiver = gateway hotkey). After that, text frames carry one JSON
message each, discriminated by ``type``. Live screen frames travel as binary frames, see
:func:`encode_frame`.
"""

from __future__ import annotations

import struct
from typing import Annotated, Literal

from pydantic import Field

from .attest import AttestationBundle
from .common import B64, SS58, Hex64, LeaseId, WireModel
from .devices import DeviceAnnouncement, DeviceStatus, ScreenInfo
from .leases import Action, ActionResult, EndReason
from .receipts import Receipt

HUB_PROTOCOL = "spare-hub/1"
HUB_PATH = "/v1/hub"
FRAME_MAGIC = b"SPF1"
_LEASE_ID_LEN = 27  # "ls_" + 24 hex


# ---- host -> gateway --------------------------------------------------------------------------


class Hello(WireModel):
    type: Literal["hello"] = "hello"
    protocol: Literal["spare-hub/1"] = HUB_PROTOCOL
    miner_hotkey: SS58
    host_version: str = Field(max_length=32)
    devices: list[DeviceAnnouncement] = Field(default_factory=list, max_length=512)


class DeviceUpdate(WireModel):
    type: Literal["device_update"] = "device_update"
    device: DeviceAnnouncement


class DeviceGone(WireModel):
    type: Literal["device_gone"] = "device_gone"
    device_pub: Hex64


class BundlePush(WireModel):
    type: Literal["bundle"] = "bundle"
    bundle: AttestationBundle


class LeaseReady(WireModel):
    type: Literal["lease_ready"] = "lease_ready"
    lease_id: LeaseId
    device_pub: Hex64
    screen: ScreenInfo
    start_receipt: Receipt


class LeaseFailed(WireModel):
    type: Literal["lease_failed"] = "lease_failed"
    lease_id: LeaseId
    error: str = Field(max_length=500)


class ActionDone(WireModel):
    type: Literal["action_result"] = "action_result"
    req_id: str = Field(max_length=64)
    lease_id: LeaseId
    result: ActionResult


class ReceiptPush(WireModel):
    type: Literal["receipt"] = "receipt"
    lease_id: LeaseId
    receipt: Receipt


class LeaseEnded(WireModel):
    type: Literal["lease_ended"] = "lease_ended"
    lease_id: LeaseId
    end_receipt: Receipt
    reason: EndReason


class NonceSigned(WireModel):
    type: Literal["nonce_signed"] = "nonce_signed"
    req_id: str = Field(max_length=64)
    device_pub: Hex64
    nonce: Hex64
    signature: B64 | None = None
    error: str | None = None


class Pong(WireModel):
    type: Literal["pong"] = "pong"
    t_ms: int


HostMessage = Annotated[
    Hello | DeviceUpdate | DeviceGone | BundlePush | LeaseReady | LeaseFailed | ActionDone | ReceiptPush
    | LeaseEnded | NonceSigned | Pong,
    Field(discriminator="type"),
]


# ---- gateway -> host --------------------------------------------------------------------------


class Welcome(WireModel):
    type: Literal["welcome"] = "welcome"
    gateway_hotkey: SS58
    netuid: int
    server_time_ms: int
    receipt_interval_ms: int = Field(gt=0)
    attest_period_blocks: int = Field(gt=0)


class LeaseStart(WireModel):
    type: Literal["lease_start"] = "lease_start"
    lease_id: LeaseId
    device_pub: Hex64
    gateway_nonce: Hex64
    max_minutes: int = Field(ge=1, le=240)


class ActionCommand(WireModel):
    type: Literal["action"] = "action"
    req_id: str = Field(max_length=64)
    lease_id: LeaseId
    action: Action


class LeaseStop(WireModel):
    type: Literal["lease_end"] = "lease_end"
    lease_id: LeaseId
    reason: EndReason


class SignNonce(WireModel):
    type: Literal["sign_nonce"] = "sign_nonce"
    req_id: str = Field(max_length=64)
    device_pub: Hex64
    nonce: Hex64
    validator_hotkey: SS58


class StreamControl(WireModel):
    """Start or stop live JPEG frames for a lease (sent when a viewer connects or leaves)."""

    type: Literal["stream"] = "stream"
    lease_id: LeaseId
    enabled: bool
    fps: int = Field(default=3, ge=1, le=10)


class Ping(WireModel):
    type: Literal["ping"] = "ping"
    t_ms: int


GatewayMessage = Annotated[
    Welcome | LeaseStart | ActionCommand | LeaseStop | SignNonce | StreamControl | Ping,
    Field(discriminator="type"),
]


# ---- binary frames ----------------------------------------------------------------------------


def encode_frame(lease_id: str, t_ms: int, jpeg: bytes) -> bytes:
    """Binary live-screen frame: ``b"SPF1" | lease_id (27 ASCII bytes) | t_ms (u64 BE) | JPEG``."""
    lid = lease_id.encode("ascii")
    if len(lid) != _LEASE_ID_LEN:
        raise ValueError("bad lease id")
    return FRAME_MAGIC + lid + struct.pack(">Q", t_ms) + jpeg


def decode_frame(data: bytes) -> tuple[str, int, bytes]:
    """Inverse of :func:`encode_frame`. Raises ValueError on malformed frames."""
    head = len(FRAME_MAGIC) + _LEASE_ID_LEN + 8
    if len(data) < head or not data.startswith(FRAME_MAGIC):
        raise ValueError("not a Spare frame")
    lease_id = data[4 : 4 + _LEASE_ID_LEN].decode("ascii")
    (t_ms,) = struct.unpack(">Q", data[4 + _LEASE_ID_LEN : head])
    return lease_id, t_ms, data[head:]


__all__ = [
    "HUB_PATH",
    "HUB_PROTOCOL",
    "ActionCommand",
    "ActionDone",
    "BundlePush",
    "DeviceGone",
    "DeviceStatus",
    "DeviceUpdate",
    "GatewayMessage",
    "Hello",
    "HostMessage",
    "LeaseEnded",
    "LeaseFailed",
    "LeaseReady",
    "LeaseStart",
    "LeaseStop",
    "NonceSigned",
    "Ping",
    "Pong",
    "ReceiptPush",
    "SignNonce",
    "StreamControl",
    "Welcome",
    "decode_frame",
    "encode_frame",
]
