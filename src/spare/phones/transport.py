"""How a miner host talks to one phone (D10).

Two implementations share this interface, and both speak the agent protocol (:mod:`spare.protocol.agent`)
through :class:`spare.phones.agent_client.AgentClient` for everything that involves keys or sessions:

* :class:`spare.phones.sim.SimPhone` — ``AgentClient`` over an in-memory stream pair to a Python
  ``SimAgent`` (reference implementation of the agent protocol, software keys, structurally real
  attestation chains under the Spare simulation root) plus a rendered ``SimScreen`` for actions.
* :class:`spare.phones.adb.AdbPhone` — ``AgentClient`` over ``adb forward`` to the Android agent app, plus
  adb (input, screencap, uiautomator, pm, am) for actions.

The phone builds every signed preimage itself: there is no generic signing call.

Concurrency: the caller serializes ``perform``, ``start_session``, ``end_session`` and ``resume_session`` per
phone.
``frame``, ``tick``, ``sign_nonce``, ``health`` and ``serial_attestation`` may run concurrently with
``perform`` and with each other; implementations must not block them behind a running action.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from ..protocol.devices import DeviceSpec
from ..protocol.leases import Action, ActionResult
from ..protocol.receipts import Receipt


class PhoneError(RuntimeError):
    """Base class for transport failures (adb, agent connection, simulated faults). Action-level problems are
    returned as ``ActionResult(ok=False)`` instead; agent error responses raise
    :class:`spare.phones.agent_client.AgentError`."""


@dataclass(frozen=True)
class PhoneHealth:
    online: bool
    boot_id: str = ""  # changes on every reboot; the host ends open leases when it changes
    battery_pct: int | None = None
    charging: bool | None = None
    temp_c: float | None = None
    thermal_status: int | None = None  # android.os.PowerManager THERMAL_STATUS_*
    open_lease_id: str | None = None
    detail: str = ""


@dataclass(frozen=True)
class SerialAttestation:
    serial_chain: list[bytes]  # DER certificates, leaf first
    identity_sig: bytes  # K_id ECDSA-P256-SHA256 DER signature over bundle_preimage (built by the phone)


@dataclass(frozen=True)
class PhoneCapabilities:
    device_owner: bool
    id_attestation: bool
    strongbox: bool
    # Free-form facts, e.g. ``agent_version`` and the agent hello's ``headless_system_user`` and ``multi_user``
    # flags as ``"true"``/``"false"`` (the host refuses phones in headless system user mode or without multi-user).
    extra: dict[str, str] = field(default_factory=dict)


@runtime_checkable
class PhoneTransport(Protocol):
    """One phone."""

    @property
    def transport_id(self) -> str:
        """Stable local id, e.g. ``sim:3`` or ``adb:R58N12ABCDE``. Never published."""
        ...

    async def open(self) -> None:
        """Connect (adb forward, agent hello). Idempotent."""
        ...

    async def close(self) -> None: ...

    async def spec(self) -> DeviceSpec:
        """Technical description, read from the phone."""
        ...

    async def capabilities(self) -> PhoneCapabilities: ...

    async def health(self) -> PhoneHealth: ...

    async def identity_chain(self, miner_hotkey: str) -> list[bytes]:
        """K_id attestation chain (DER, leaf first). Enrolls K_id for ``miner_hotkey`` on first use; afterwards
        returns the existing chain (re-enrolling is an explicit operator action, it changes device_pub)."""
        ...

    async def serial_attestation(self, anchor_block_hash_hex: str, miner_hotkey: str) -> SerialAttestation:
        """Phone-built bundle proof for one attestation period (see agent op ``serial_attest``)."""
        ...

    async def sign_nonce(self, nonce_hex: str, validator_hotkey: str) -> bytes:
        """K_id signature over nonce_preimage(nonce, validator, own device_pub), built by the phone."""
        ...

    async def start_session(self, lease_id: str, gateway_nonce: str, miner_hotkey: str) -> Receipt:
        """Create and switch to a fresh throwaway user (sim: reset state); returns the START receipt."""
        ...

    async def tick(self, lease_id: str, seq: int) -> Receipt:
        """The TICK receipt numbered ``seq`` of the open session (agent op ``session_tick``): a new one when ``seq``
        is the next number, the last one again when its answer was lost, so a retry never leaves a gap."""
        ...

    async def end_session(self, lease_id: str) -> Receipt | None:
        """Switch back, remove the throwaway user (sim: wipe), return the END receipt, or None if there was
        no open session. Idempotent."""
        ...

    async def resume_session(self, lease_id: str) -> bool:
        """After a host restart: adopt the session ``lease_id`` that is still open on the phone, so ticks and actions
        continue. True only when the agent's status shows ``open_lease_id == lease_id`` on the boot this transport
        is connected to, with a secondary user (the session's, ``status.current_user``) in the foreground; False
        otherwise (the host then ends the session with the phone's END receipt)."""
        ...

    async def perform(self, action: Action, timeout_s: float | None = None) -> ActionResult:
        """Execute one renter action inside the current session within ``timeout_s`` (the gateway's
        ``ActionCommand.timeout_ms``; None = the implementation default). Never raises for action errors:
        returns ``ActionResult(ok=False, error_code=..., error=...)`` instead (``TIMEOUT`` on deadline)."""
        ...

    async def frame(self, max_size: int = 720, quality: int = 60) -> bytes:
        """Latest screen as JPEG for live streaming (cheap, may be lower quality than a screenshot). Raises
        :class:`PhoneError` outside a session, so the owner's user 0 screen is never streamed."""
        ...
