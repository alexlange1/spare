"""Miner host <-> phone agent protocol (Android app ``network.spare.agent`` or the Python SimAgent).

Transport: the agent listens on the abstract local socket ``spare-agent`` (this name overrides the
``spare_agent`` spelling in research brief 03). The host reaches it with
``adb forward tcp:<port> localabstract:spare-agent``. The agent accepts only peers whose uid is 2000
(shell, i.e. adbd) or 0 (root), checked with ``LocalSocket.getPeerCredentials()``.

Framing: one JSON object per line (UTF-8, ``\\n`` terminated), at most :data:`MAX_LINE_BYTES` per line.
Request ``{"id": int, "op": str, "args": {...}}`` -> response ``{"id": int, "ok": bool, "result": {...},
"error": str | null}``. Requests may be pipelined; responses carry the request id and may arrive out of
order. Byte strings are standard base64.

The agent builds EVERY signed preimage itself (see :mod:`spare.protocol.attest` and
:mod:`spare.protocol.receipts`). There is deliberately no generic "sign these bytes" op.

=================  ==========================================  ================================================
op                 args                                        result
=================  ==========================================  ================================================
hello              -                                           agent_version, sdk_int, manufacturer, brand,
                                                               model, device, product, android_release,
                                                               os_patch_level, device_owner, id_attestation,
                                                               strongbox, boot_id, screen {width, height,
                                                               density_dpi}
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
session_tick       lease_id                                    receipt (kind tick, next seq, served_ms from
                                                               the phone's monotonic clock)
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


class AgentRequest(WireModel):
    id: int = Field(ge=0)
    op: str
    args: dict[str, Any] = Field(default_factory=dict)


class AgentResponse(WireModel):
    id: int = Field(ge=0)
    ok: bool
    result: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
