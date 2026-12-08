"""Miner host <-> gateway hub and miner host <-> validator probe link (D8).

Hub: the host dials ``WS /v1/hub`` on the gateway; the HTTP upgrade request carries btauth headers (method
``GET``, path ``/v1/hub``, empty body). Their receiver, like ``Welcome.gateway_hotkey``, is the subnet OWNER
hotkey: the gateway holds no hotkey of its own (it signs period headers with the gateway signing key named in
the owner's trust message, :mod:`spare.protocol.trust`). A host without a configured owner hotkey reads it from
``TrustInfo.owner_hotkey`` at the gateway's ``GET /v1/trust``. A new socket from the same miner hotkey replaces
the old one.

Probe link: the host also dials ``WS /v1/probe`` on every validator that serves one (endpoint from the
validator's on-chain axon or the host's static list), same btauth scheme with the validator hotkey as receiver.
Proofs (bundles, nonce signatures) therefore reach validators even when the gateway withholds them. The validator
speaks first: ``ProbeWelcome.signature`` is its hotkey's sr25519 signature over :func:`probe_welcome_preimage`
(the miner hotkey, the btauth nonce of this upgrade request and ``server_time_ms``), so it proves the hotkey and is
bound to this connection. The host sends ``Hello`` and bundles only after that signature verified. Axons have no
TLS, so ``ws://`` probe links carry the bundles' serial chains in clear text; a host that sets
``MinerConfig.plaintext_bundles`` to false sends bundles only on ``wss://`` links (validators then get them from
the gateway relay). A host may also serve a public btauth endpoint (``POST`` :data:`PUBLIC_NONCE_PATH`, receiver
= the miner hotkey) that validators try after the probe link and the gateway relay.

Text frames carry one JSON message each, discriminated by ``type``. Live screen frames travel as binary
frames on the hub only (:func:`encode_frame`).

Rules the receiving side enforces (violations close the socket and are logged as host faults):

* ``Hello.miner_hotkey`` equals the btauth signer of the socket.
* Every announcement, bundle and receipt on the socket names that same miner hotkey.
* Every ``device_pub`` a message names was announced on this socket; at most :data:`MAX_DEVICES_PER_HOST` are
  announced on one socket at a time.
* ``Hello`` fits :data:`MAX_HELLO_BYTES`; every later message, text or binary, fits :data:`MAX_HOST_MESSAGE_BYTES`
  (checked before it is parsed), and ``DeviceUpdate`` and ``BundlePush`` also :data:`MAX_DEVICE_UPDATE_BYTES` and
  :data:`MAX_BUNDLE_PUSH_BYTES`. Messages are never compressed (no permessage-deflate).
* ``LeaseReady``, ``LeaseFailed``, ``ReceiptPush``, ``LeaseEnded`` and ``ActionDone`` refer to leases the gateway
  gave to this miner hotkey, so after a reconnect the gateway accepts ``LeaseEnded`` and ``ReceiptPush`` on the
  new socket for the leases in ``Welcome.open_leases``.

Ownership: an announcement claims its ``device_pub`` only if it proves it: the ``K_id`` chain verifies for the
socket's miner hotkey (the enrollment challenge binds ``K_id`` to one hotkey) and its leaf key is that
``device_pub``. An announcement that proves nothing is logged as a host fault and ignored, without closing the
socket: it never takes, blocks or redirects a ``device_pub``, and nonces for a phone go only to the socket that
proved it. Its bundles are still taken, and rejected. A ``DeviceGone`` for a phone that another socket holds changes
nothing (host fault ``foreign_device_gone``).

Liveness: the gateway sends ``Welcome`` before anything else on a socket. It pings every ``hub_ping_s`` and drops a
socket whose host answers no ``Pong`` for three pings, or does not take a message within ten seconds (it stopped
reading). It proves that phones are alive with ``SignNonce`` of its own (``validator_hotkey`` = the gateway signing
key named in the trust message) every ``Timing.liveness_interval_s``, within the host's per-requester budget of
:data:`NONCES_PER_PROBE_INTERVAL`: a phone that does not answer, or was announced again without answering, is not
admitted. A leased phone's receipts prove it, so it is asked only while no receipt does.

Delivery: the host stores ``LeaseReady``, ``ReceiptPush`` and ``LeaseEnded`` in an outbox before sending them,
each with its ``outbox_id``. The gateway answers :class:`Ack` with that id once it has committed what the message
changes to its database (also for a duplicate or a message it ignores), and the host deletes outbox rows only on
``Ack``. Unacknowledged messages are replayed after the next ``Welcome``. The gateway dedupes ``LeaseReady``,
``ReceiptPush`` on ``(lease_id, seq)`` and ``LeaseEnded``. WebSocket pings only check that the peer is alive.

Reconnects: the gateway keeps a lease ACTIVE for ``lease_reconnect_grace`` after a host socket drops and ends it
with DEVICE_LOST afterwards. ``Hello.open_leases`` lists the host's running leases and also the leases it ended
locally whose ``LeaseEnded`` is not yet confirmed (with ``last_seq``/``served_ms`` of the END receipt). On
``Hello`` the gateway ends any open lease missing from ``Hello.open_leases`` and answers ``Welcome`` with the
leases it keeps, a lease it is already ending included; right after ``Welcome`` it sends ``LeaseStop`` again for
each kept lease it is ending and ``LeaseExpiry`` again for the others (either may have died with the old socket).
A phone stays reserved until every lease on it is finalized. The host ends (on the phone, without telling the
gateway) any running session missing from ``Welcome.open_leases`` and drops the leases missing from it from its
outbox; then it replays the outbox and re-sends its current bundles.

Sessions: the host sends ``DeviceUpdate`` (status ``available``) after a session ends, and hard-stops a lease at
``expires_ms + Welcome.lease_reconnect_grace_ms`` on its estimated gateway clock (from ``Ping`` and ``Welcome``).
It gives a phone less time to start a session than the gateway's provisioning timeout
(:attr:`spare.config.Timing.provision_timeout_s`), and a ``LeaseStop`` that arrives while the phone is still
starting the session ends it as soon as it started (the host answers ``LeaseFailed``). The gateway answers a
``LeaseReady`` or ``ReceiptPush`` of a lease that is not open with ``LeaseStop`` (once per lease).
"""

from __future__ import annotations

import struct
from typing import Annotated, Literal

from pydantic import Field

from .attest import AttestationBundle
from .common import B64, MAX_SAFE_INT, SS58, Hex64, LeaseId, WireModel
from .devices import DeviceAnnouncement, ScreenInfo
from .leases import Action, ActionResult, EndReason
from .receipts import Receipt

HUB_PROTOCOL = "spare-hub/1"
HUB_PATH = "/v1/hub"
PROBE_PATH = "/v1/probe"
PUBLIC_NONCE_PATH = "/v1/nonce"  # a miner host's optional public btauth endpoint: NonceRequest -> NonceResponse
FRAME_MAGIC = b"SPF1"
TAG_PROBE_WELCOME = b"spare/probe-welcome/v1"
MAX_DEVICES_PER_HOST = 512  # phones announced on one socket at a time
MAX_HELLO_BYTES = 4 * 1024 * 1024
MAX_HOST_MESSAGE_BYTES = 4 * 1024 * 1024
"""Every hub message after ``Hello``, text or binary: an ``ActionDone`` carries a full-screen JPEG in base64 (a photo
at quality 95 on a 1440x3200 screen is about 2.2 MiB)."""
MAX_DEVICE_UPDATE_BYTES = 64 * 1024
MAX_BUNDLE_PUSH_BYTES = 128 * 1024  # real bundles are 10 to 30 KiB
MAX_ACK_IDS = 1024
NONCES_PER_PROBE_INTERVAL = 4
"""Nonce signatures one requester (a validator, or the gateway's liveness check with its signing key) may ask of one
phone per probe interval (the bucket's burst and refill), one at a time: a probe tries at most three paths (probe
link, gateway relay, public endpoint), and the gateway asks twice per probe interval. Hosts answer more with
``NonceSigned.error`` ``rate_limited`` or ``busy`` without asking the phone, and the gateway relay with
``RATE_LIMITED``, so one requester cannot crowd a phone's signer."""
_LEASE_ID_LEN = 27  # "ls_" + 24 hex

OutboxId = Annotated[int, Field(ge=1, le=MAX_SAFE_INT)]
"""A row of the host's outbox (``LeaseReady``, ``ReceiptPush``, ``LeaseEnded``), acknowledged by :class:`Ack`."""


def probe_welcome_preimage(miner_hotkey: str, btauth_nonce: str, server_time_ms: int) -> bytes:
    """Bytes the validator hotkey signs in :class:`ProbeWelcome`: ``b"spare/probe-welcome/v1|" + miner_hotkey + "|"
    + btauth_nonce + "|" + server_time_ms`` (ASCII; the nonce is the decimal ``X-Bittensor-Nonce`` the host signed
    the upgrade request with)."""
    return TAG_PROBE_WELCOME + f"|{miner_hotkey}|{btauth_nonce}|{server_time_ms}".encode()


# ---- host -> gateway / validator -----------------------------------------------------------------


class OpenLease(WireModel):
    lease_id: LeaseId
    device_pub: Hex64
    last_seq: int = Field(ge=0)
    served_ms: int = Field(ge=0)


class Hello(WireModel):
    type: Literal["hello"] = "hello"
    protocol: Literal["spare-hub/1"] = HUB_PROTOCOL
    miner_hotkey: SS58
    host_version: str = Field(max_length=32)
    boot_ms: int = Field(ge=0, description="host process start time, detects host restarts")
    devices: list[DeviceAnnouncement] = Field(default_factory=list, max_length=MAX_DEVICES_PER_HOST)
    open_leases: list[OpenLease] = Field(default_factory=list, max_length=MAX_DEVICES_PER_HOST)


class DeviceUpdate(WireModel):
    type: Literal["device_update"] = "device_update"
    device: DeviceAnnouncement


class DeviceGone(WireModel):
    type: Literal["device_gone"] = "device_gone"
    device_pub: Hex64


class BundlePush(WireModel):
    type: Literal["bundle"] = "bundle"
    bundle: AttestationBundle


_OUTBOX_ID = "the host's outbox row: the gateway answers Ack with it once stored (None: not sent from an outbox)"


class LeaseReady(WireModel):
    type: Literal["lease_ready"] = "lease_ready"
    lease_id: LeaseId
    device_pub: Hex64
    screen: ScreenInfo
    start_receipt: Receipt
    outbox_id: OutboxId | None = Field(default=None, description=_OUTBOX_ID)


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
    outbox_id: OutboxId | None = Field(default=None, description=_OUTBOX_ID)


class LeaseEnded(WireModel):
    type: Literal["lease_ended"] = "lease_ended"
    lease_id: LeaseId
    reason: EndReason
    last_seq: int = Field(ge=0)
    end_receipt: Receipt | None = Field(default=None, description="None if the phone could not sign (lost)")
    outbox_id: OutboxId | None = Field(default=None, description=_OUTBOX_ID)


class NonceSigned(WireModel):
    type: Literal["nonce_signed"] = "nonce_signed"
    req_id: str = Field(max_length=64)
    device_pub: Hex64
    nonce: Hex64
    signature: B64 | None = None
    error: str | None = Field(default=None, max_length=200)


class Pong(WireModel):
    type: Literal["pong"] = "pong"
    t_ms: int = Field(ge=0, description="host clock when the pong was sent")
    echo_t_ms: int = Field(ge=0, description="t_ms of the ping being answered")


HostMessage = Annotated[
    Hello | DeviceUpdate | DeviceGone | BundlePush | LeaseReady | LeaseFailed | ActionDone | ReceiptPush
    | LeaseEnded | NonceSigned | Pong,
    Field(discriminator="type"),
]


# ---- gateway -> host -------------------------------------------------------------------------


class Welcome(WireModel):
    type: Literal["welcome"] = "welcome"
    gateway_hotkey: SS58
    netuid: int
    server_time_ms: int
    receipt_interval_ms: int = Field(gt=0)
    attest_period_blocks: int = Field(gt=0)
    ledger_period_ms: int = Field(gt=0)
    lease_reconnect_grace_ms: int = Field(gt=0)
    open_leases: list[LeaseId] = Field(default_factory=list, description="gateway view after reconcile")


class LeaseStart(WireModel):
    type: Literal["lease_start"] = "lease_start"
    lease_id: LeaseId
    device_pub: Hex64
    gateway_nonce: Hex64
    expires_ms: int = Field(ge=0, description="gateway clock; host hard-stops at expires_ms + grace")


class LeaseExpiry(WireModel):
    """Sent after an extension."""

    type: Literal["lease_expiry"] = "lease_expiry"
    lease_id: LeaseId
    expires_ms: int = Field(ge=0)


class ActionCommand(WireModel):
    type: Literal["action"] = "action"
    req_id: str = Field(max_length=64)
    lease_id: LeaseId
    timeout_ms: int = Field(gt=0, le=600_000)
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
    t_ms: int = Field(ge=0, description="sender clock")


class Ack(WireModel):
    """The gateway has committed these outbox messages (or deliberately ignored them): the host deletes them."""

    type: Literal["ack"] = "ack"
    outbox_ids: list[OutboxId] = Field(min_length=1, max_length=MAX_ACK_IDS)


GatewayMessage = Annotated[
    Welcome | LeaseStart | LeaseExpiry | ActionCommand | LeaseStop | SignNonce | StreamControl | Ping | Ack,
    Field(discriminator="type"),
]


# ---- validator -> host (probe link) ------------------------------------------------------------


class ProbeWelcome(WireModel):
    """The validator's greeting, sent first. ``signature`` proves ``validator_hotkey`` for this connection."""

    type: Literal["probe_welcome"] = "probe_welcome"
    validator_hotkey: SS58
    netuid: int
    server_time_ms: int = Field(ge=0)
    signature: str = Field(pattern=r"^[0-9a-f]{128}$", description="sr25519 by validator_hotkey over "
                                                                   "probe_welcome_preimage(miner_hotkey, "
                                                                   "btauth nonce, server_time_ms), hex")


ValidatorMessage = Annotated[ProbeWelcome | SignNonce | Ping, Field(discriminator="type")]
"""On the probe link the host sends Hello, DeviceUpdate, DeviceGone, BundlePush, NonceSigned and Pong."""


# ---- binary frames ---------------------------------------------------------------------------


def encode_frame(lease_id: str, t_ms: int, jpeg: bytes) -> bytes:
    """Binary live-screen frame: ``b"SPF1" | lease_id (27 ASCII bytes) | t_ms (u64 BE) | JPEG``."""
    lid = lease_id.encode("ascii")
    if len(lid) != _LEASE_ID_LEN:
        raise ValueError("bad lease id")
    if not 0 <= t_ms < 2**64:
        raise ValueError("t_ms out of range")
    return FRAME_MAGIC + lid + struct.pack(">Q", t_ms) + jpeg


def decode_frame(data: bytes) -> tuple[str, int, bytes]:
    """Inverse of :func:`encode_frame`. Raises ValueError on malformed frames."""
    head = len(FRAME_MAGIC) + _LEASE_ID_LEN + 8
    if len(data) < head or not data.startswith(FRAME_MAGIC):
        raise ValueError("not a Spare frame")
    lease_id = data[4 : 4 + _LEASE_ID_LEN].decode("ascii")
    (t_ms,) = struct.unpack(">Q", data[4 + _LEASE_ID_LEN : head])
    return lease_id, t_ms, data[head:]
