"""Miner host <-> on-phone agent app protocol.

The agent app listens on the abstract local socket ``spare-agent``; the host reaches it with
``adb forward tcp:<port> localabstract:spare-agent``. The agent accepts only peers with uid 2000
(shell) or 0 (root) and requires the per-device secret in ``hello``.

Framing: one JSON object per line (UTF-8, ``\\n`` terminated), at most 4 MiB per line.
Request ``{"id": int, "op": str, "args": {...}}`` -> response ``{"id": int, "ok": bool,
"result": {...}, "error": str | null}``. Byte strings are standard base64.

Ops (args -> result):

==================  ===================================================  ===========================================
op                  args                                                 result
==================  ===================================================  ===========================================
hello               secret                                               agent_version, sdk_int, manufacturer, brand,
                                                                         model, device, product, android_release,
                                                                         os_patch_level, device_owner (bool),
                                                                         id_attestation (bool), strongbox (bool),
                                                                         screen {width, height, density_dpi}
enroll              challenge_b64                                        identity_chain_b64 [leaf first]
identity            -                                                    identity_chain_b64 (enrolls must exist)
serial_attest       challenge_b64, preimage_b64                          serial_chain_b64, identity_sig_b64
sign                payload_b64                                          sig_b64 (K_id ECDSA-P256-SHA256, DER)
session_start       lease_id                                             user_id
session_end         lease_id                                             removed (bool)
status              -                                                    battery_pct, charging, thermal_status,
                                                                         temp_c, current_user, users [int]
policy_apply        -                                                    applied [str]
==================  ===================================================  ===========================================
"""

from __future__ import annotations

from typing import Any

from pydantic import Field

from .common import WireModel

AGENT_SOCKET_NAME = "spare-agent"
AGENT_PACKAGE = "network.spare.agent"
MAX_LINE_BYTES = 4 * 1024 * 1024

OPS = (
    "hello",
    "enroll",
    "identity",
    "serial_attest",
    "sign",
    "session_start",
    "session_end",
    "status",
    "policy_apply",
)


class AgentRequest(WireModel):
    id: int = Field(ge=0)
    op: str
    args: dict[str, Any] = Field(default_factory=dict)


class AgentResponse(WireModel):
    id: int = Field(ge=0)
    ok: bool
    result: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
