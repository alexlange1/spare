"""Miner host <-> phone agent protocol (Android app ``network.spare.agent`` or the Python SimAgent).

Transport: the agent listens on the abstract local socket ``spare-agent`` (this name overrides the
``spare_agent`` spelling in research brief 03). The host reaches it with
``adb forward tcp:<port> localabstract:spare-agent``. The agent accepts only peers whose uid is 2000
(shell, i.e. adbd) or 0 (root), checked with ``LocalSocket.getPeerCredentials()``.

Framing: one JSON object per line (UTF-8, ``\\n`` terminated), at most :data:`MAX_LINE_BYTES` per line.
Request ``{"id": int, "op": str, "args": {...}}`` -> response ``{"id": int, "ok": bool, "result": {...},
"error": str | null}``. Requests may be pipelined; responses carry the request id and may arrive out of
order. Byte strings are standard base64.

Value types: ``os_patch_level`` is an integer YYYYMM; ``temp_c`` is a float or null; ``battery_pct``,
``charging`` and ``thermal_status`` may be null; ``current_user`` and ``users`` are ints; screen width and
height are portrait physical pixels. ``hello`` also returns ``protocol`` (= :data:`AGENT_PROTOCOL`), ``abi``
(``Build.SUPPORTED_ABIS[0]``), ``headless_system_user`` (bool) and ``multi_user`` (bool); hosts refuse to enroll
phones in headless-system-user mode or without multi-user support.

Errors: ``ok: false`` with ``error`` one of the ``ERR_*`` codes below and ``result: {"detail": str}`` holding
a short non-secret hint (for ``unsupported``: ``id_attestation``, ``not_device_owner``,
``device_properties_attestation`` or ``not_profile_owner``).

Lanes (Android agent): slow or state-changing ops run one at a time; reads and ticks run concurrently; nonce
signatures run one at a time behind a short queue and are refused with ``busy`` when it is full, so a flood of
them never delays ticks or status reads.

Strictness (both the Android agent and the SimAgent): unknown request fields or args are ``bad_args``; hex must
be lower case, ``lease_id`` ``ls_`` + 24 hex, hotkeys SS58; ``session_tick``/``session_end`` for a lease other
than the open one return ``no_session``; ``enroll`` with ``force`` while a session is open returns
``session_open``; a line that is not a JSON object with a valid id (0 <= id <= 2**53 - 1) closes the connection.

The agent builds EVERY signed preimage itself (see :mod:`spare.protocol.attest` and
:mod:`spare.protocol.receipts`). There is deliberately no generic "sign these bytes" op.

=================  ==========================================  ================================================
op                 args                                        result
=================  ==========================================  ================================================
hello              -                                           agent_version, sdk_int, manufacturer, brand,
                                                               model, device, product, android_release,
                                                               os_patch_level, device_owner, id_attestation,
                                                               strongbox, boot_id, screen {width, height,
                                                               density_dpi}, headless_system_user,
                                                               multi_user (both required by hosts)
enroll             miner_hotkey, force (bool, default false)   identity_chain_b64 [leaf first], device_pub.
                                                               Error ``already_enrolled`` if K_id exists and not
                                                               force; force deletes and recreates K_id (new
                                                               device_pub).
identity           -                                           identity_chain_b64, device_pub (error
                                                               ``not_enrolled``)
serial_attest      anchor_block_hash_hex, miner_hotkey         serial_chain_b64 [leaf first], identity_sig_b64.
                                                               Phone computes serial_challenge(anchor,
                                                               hotkey, SPKI(K_id)), creates K_ser with
                                                               ID_TYPE_BASE_INFO|ID_TYPE_SERIAL, signs
                                                               bundle_preimage(anchor, hotkey, SPKI(K_ser))
                                                               with K_id, deletes K_ser.
sign_nonce         nonce_hex, validator_hotkey                 sig_b64 over nonce_preimage(nonce, validator,
                                                               own device_pub)
session_start      lease_id, gateway_nonce, miner_hotkey       user_id, receipt (Receipt JSON, kind start,
                                                               seq 0). Error ``session_open`` if a session is
                                                               already open.
session_tick       lease_id, seq (int >= 1)                    receipt (kind tick, served_ms from the phone's
                                                               monotonic clock) numbered seq: a new one when
                                                               seq is the next number, the last one issued
                                                               again when seq is its number (the host lost the
                                                               answer); ``bad_args`` for any other seq. So a
                                                               retried tick never skips a number.
session_end        lease_id                                    receipt (kind end) or error ``no_session``.
                                                               Switches back to user 0 and removes the
                                                               throwaway user.
status             -                                           battery_pct, charging, thermal_status, temp_c,
                                                               current_user, users [int], boot_id,
                                                               open_lease_id (or null)
policy_apply       -                                           applied [str]
=================  ==========================================  ================================================
"""

from __future__ import annotations

from typing import Any

from pydantic import Field

from .common import WireModel

AGENT_SOCKET_NAME = "spare-agent"
AGENT_PACKAGE = "network.spare.agent"
AGENT_ADMIN_COMPONENT = "network.spare.agent/.SpareAdminReceiver"
AGENT_PROTOCOL = "spare-agent/1"
MAX_LINE_BYTES = 4 * 1024 * 1024
ALLOWED_PEER_UIDS = (0, 2000)

OPS = (
    "hello",
    "enroll",
    "identity",
    "serial_attest",
    "sign_nonce",
    "session_start",
    "session_tick",
    "session_end",
    "status",
    "policy_apply",
)

# Error strings the agent returns in AgentResponse.error.
ERR_ALREADY_ENROLLED = "already_enrolled"
ERR_NOT_ENROLLED = "not_enrolled"
ERR_SESSION_OPEN = "session_open"
ERR_NO_SESSION = "no_session"
ERR_UNSUPPORTED = "unsupported"
ERR_BAD_ARGS = "bad_args"
ERR_INTERNAL = "internal"
ERR_BUSY = "busy"  # sign_nonce: too many nonce signatures waiting


class AgentRequest(WireModel):
    id: int = Field(ge=0)
    op: str
    args: dict[str, Any] = Field(default_factory=dict)


class AgentResponse(WireModel):
    id: int = Field(ge=0)
    ok: bool
    result: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
