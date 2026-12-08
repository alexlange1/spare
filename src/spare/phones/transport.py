"""How a miner host talks to one phone (D10).

Two implementations share this interface:

* :mod:`spare.phones.sim` — :class:`SimPhone`, an in-process simulated Android phone with a rendered
  screen, software keys and structurally real attestation chains under the Spare simulation root.
* :mod:`spare.phones.adb` — :class:`AdbPhone`, a real phone over USB or Wi-Fi ADB plus the on-device
  agent app (``spare.protocol.agent``).

The miner host never knows which one it drives. Everything above this layer is production code.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from ..protocol.devices import DeviceSpec
from ..protocol.leases import Action, ActionResult


@dataclass(frozen=True)
class PhoneHealth:
    online: bool
    battery_pct: int | None = None
    charging: bool | None = None
    temp_c: float | None = None
    thermal_status: int | None = None  # android.os.PowerManager THERMAL_STATUS_*
    detail: str = ""


@dataclass(frozen=True)
class SerialAttestation:
    serial_chain: list[bytes]  # DER certificates, leaf first
    identity_sig: bytes  # K_id ECDSA-P256-SHA256 DER signature over the bundle preimage


@dataclass(frozen=True)
class PhoneCapabilities:
    device_owner: bool
    id_attestation: bool
    strongbox: bool
    extra: dict[str, str] = field(default_factory=dict)


@runtime_checkable
class PhoneTransport(Protocol):
    """One phone. All methods are async and must be safe to call from one task at a time."""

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

    async def identity_chain(self, enroll_challenge: bytes) -> list[bytes]:
        """K_id attestation chain (DER, leaf first). Creates K_id with ``enroll_challenge`` on first use."""
        ...

    async def serial_attestation(self, challenge: bytes, bundle_preimage: bytes) -> SerialAttestation:
        """Fresh K_ser chain for ``challenge`` plus K_id's signature over ``bundle_preimage``."""
        ...

    async def sign(self, payload: bytes) -> bytes:
        """K_id ECDSA-P256-SHA256 signature (DER) over ``payload``."""
        ...

    async def start_session(self, lease_id: str) -> None:
        """Create and switch to a fresh throwaway user (sim: reset state). Raises on failure."""
        ...

    async def end_session(self, lease_id: str) -> None:
        """Switch back and remove the throwaway user (sim: wipe state). Must be idempotent."""
        ...

    async def perform(self, action: Action) -> ActionResult:
        """Execute one renter action inside the current session. Never raises for action errors:
        returns ``ActionResult(ok=False, error=...)`` instead."""
        ...

    async def frame(self, max_size: int = 720, quality: int = 60) -> bytes:
        """Latest screen as JPEG for live streaming (cheap, may be lower quality than a screenshot)."""
        ...
