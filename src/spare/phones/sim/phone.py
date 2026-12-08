"""SimPhone: a simulated phone behind :class:`~spare.phones.transport.PhoneTransport`.

Keys and sessions go through a real :class:`~spare.phones.agent_client.AgentClient` over an in-memory stream
pair to the phone's :class:`~spare.phones.sim.agent.SimAgent`, exactly as :class:`~spare.phones.adb.AdbPhone`
talks to the Android agent over ``adb forward``. Renter actions run on the phone's
:class:`~spare.phones.sim.screen.SimScreen` after the spec's ``action_latency_ms``.

As on hardware, an action runs only while the lease's throwaway user is in the foreground on the same boot:
before every action the agent is asked for its status, and a reboot or a session the agent no longer reports
answers ``not_in_session``. Live frames are served only during a session.

Concurrency (transport contract): the caller serializes ``perform``, ``start_session`` and ``end_session``;
``frame``, ``tick``, ``sign_nonce``, ``health`` and ``serial_attestation`` run concurrently with them (agent
requests are pipelined, screen work runs on worker threads).
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from ...attestation.simca import SimCA
from ...config import SimPhoneSpec
from ...protocol.agent import ERR_NO_SESSION, ERR_NOT_ENROLLED
from ...protocol.common import slugify
from ...protocol.devices import DeviceSpec, SecurityLevel
from ...protocol.leases import ACTION_TIMEOUT_MS, Action, ActionError, ActionResult, ActionType
from ...protocol.receipts import Receipt
from ..agent_client import (
    AgentClient,
    AgentClientError,
    AgentConnectionError,
    AgentError,
    AgentHello,
    AgentStatus,
)
from ..transport import PhoneCapabilities, PhoneError, PhoneHealth, SerialAttestation
from .agent import Clock, SimAgent
from .screen import PageFetch, SimScreen

log = logging.getLogger(__name__)

SIM_ABI = "arm64-v8a"
SIM_CA_DIR = "simca"
MAX_ERROR_CHARS = 500


class SimPhoneError(PhoneError):
    """The simulated phone cannot do this right now (no session for frames, an implausible spec)."""


@dataclass(frozen=True)
class SimPhoneTimeouts:
    """Deadlines in seconds, as for :class:`~spare.phones.adb.AdbPhoneTimeouts`. ``action_s`` is the default
    per-action deadline (``Timing.action_timeout_s``); install_apk and list_elements use
    :data:`~spare.protocol.leases.ACTION_TIMEOUT_MS`."""

    action_s: float = 15.0
    agent_s: float = 10.0  # quick agent ops: hello, identity, sign_nonce, session_tick
    session_s: float = 60.0  # session_start / session_end
    attest_s: float = 60.0  # enroll / serial_attest
    status_s: float = 3.0  # health and the per-action session check


@dataclass(frozen=True)
class _Session:
    lease_id: str
    user_id: int
    boot_id: str


class _NotInSession(Exception):
    pass


class SimPhone:
    """One simulated phone (``transport_id`` ``sim:<index>``)."""

    def __init__(self, agent: SimAgent, *, timeouts: SimPhoneTimeouts | None = None) -> None:
        self._agent = agent
        self._spec = agent.spec
        self._timeouts = timeouts or SimPhoneTimeouts()
        self._label = f"sim:{self._spec.index}"
        self._open_lock = asyncio.Lock()
        self._client: AgentClient | None = None
        self._hello: AgentHello | None = None
        self._boot_id: str | None = None
        self._session: _Session | None = None

    # ------------------------------------------------------------------ connection

    @property
    def transport_id(self) -> str:
        return self._label

    @property
    def agent(self) -> SimAgent:
        """The simulated phone itself (tests and demos use it to reboot the phone)."""
        return self._agent

    @property
    def screen(self) -> SimScreen:
        return self._agent.screen

    @property
    def boot_id(self) -> str | None:
        """Boot id last reported by the agent."""
        return self._boot_id

    async def open(self) -> None:
        """Connect to the agent and say hello. Idempotent; reconnects a dropped connection (e.g. a reboot)."""
        async with self._open_lock:
            if self._client is not None and not self._client.closed:
                return
            await self._disconnect()
            reader, writer = self._agent.connect()
            client = AgentClient(reader, writer, default_timeout_s=self._timeouts.agent_s, name=self._label)
            client.start()
            try:
                self._hello = await client.hello()
            except BaseException:
                await client.close()
                raise
            self._client = client
            self._on_boot_id(self._hello.boot_id)
            log.info("%s connected to the simulated agent", self._label)

    async def close(self) -> None:
        """Disconnect and stop the phone's background tasks (its key and state are kept). Idempotent."""
        async with self._open_lock:
            await self._disconnect()
            self._session = None
            await self._agent.aclose()

    async def _disconnect(self) -> None:
        client, self._client = self._client, None
        if client is not None:
            await client.close()

    async def _client_ready(self) -> AgentClient:
        if self._client is None or self._client.closed:
            await self.open()
        if self._client is None:
            raise SimPhoneError("agent is not connected")
        return self._client

    def _on_boot_id(self, boot_id: str) -> None:
        if self._boot_id is not None and boot_id != self._boot_id:
            log.warning("%s rebooted", self._label, extra={"event": "phone_rebooted"})
        self._boot_id = boot_id
        if self._session is not None and self._session.boot_id != boot_id:
            self._session = None

    async def _status(self) -> AgentStatus:
        """Agent status; reconnects once when the connection turns out to be gone (a reboot drops it, and the
        client may notice only on its next request). ``status`` is a read, so the retry is safe."""
        client = await self._client_ready()
        try:
            return await client.status(timeout_s=self._timeouts.status_s)
        except AgentConnectionError:
            log.info("%s agent connection lost, reconnecting", self._label)
        client = await self._client_ready()
        return await client.status(timeout_s=self._timeouts.status_s)

    # ------------------------------------------------------------------ description

    async def _hello_info(self) -> AgentHello:
        await self._client_ready()
        if self._hello is None:
            raise SimPhoneError("agent hello missing")
        return self._hello

    async def spec(self) -> DeviceSpec:
        """Technical description from the agent's hello (as the adb phone builds it)."""
        hello = await self._hello_info()
        try:
            return DeviceSpec(
                manufacturer=hello.manufacturer,
                brand=hello.brand,
                model=hello.model,
                model_slug=slugify(hello.model),
                android_release=hello.android_release,
                sdk_int=hello.sdk_int,
                os_patch_level=hello.os_patch_level,
                security_level=SecurityLevel.STRONGBOX if hello.strongbox else SecurityLevel.TEE,
                screen=hello.screen,
                abi=SIM_ABI,
            )
        except ValidationError as exc:
            raise SimPhoneError(f"phone reports an unsupported spec: {exc.errors()[0]['msg']}") from exc

    async def capabilities(self) -> PhoneCapabilities:
        """Device-owner, ID-attestation and StrongBox flags plus the hello's user-model flags (``extra``)."""
        hello = await self._hello_info()
        return PhoneCapabilities(
            device_owner=hello.device_owner,
            id_attestation=hello.id_attestation,
            strongbox=hello.strongbox,
            extra={"agent_version": hello.agent_version, "sdk_int": str(hello.sdk_int), "simulated": "true",
                   "headless_system_user": _flag(hello.headless_system_user), "multi_user": _flag(hello.multi_user)},
        )

    async def health(self) -> PhoneHealth:
        """Agent status. Never raises: an unreachable phone is ``online=False`` with a reason."""
        try:
            status = await self._status()
        except (AgentClientError, SimPhoneError) as exc:
            return PhoneHealth(online=False, boot_id=self._boot_id or "", detail=str(exc)[:200])
        self._on_boot_id(status.boot_id)
        return PhoneHealth(online=True, boot_id=status.boot_id, battery_pct=status.battery_pct,
                           charging=status.charging, temp_c=status.temp_c, thermal_status=status.thermal_status,
                           open_lease_id=status.open_lease_id, detail="simulated")

    # ------------------------------------------------------------------ keys

    async def identity_chain(self, miner_hotkey: str) -> list[bytes]:
        """The K_id chain; enrolls K_id for ``miner_hotkey`` when the phone has none yet."""
        client = await self._client_ready()
        try:
            identity = await client.identity()
        except AgentError as exc:
            if exc.code != ERR_NOT_ENROLLED:
                raise
            identity = await client.enroll(miner_hotkey, timeout_s=self._timeouts.attest_s)
        return identity.identity_chain

    async def serial_attestation(self, anchor_block_hash_hex: str, miner_hotkey: str) -> SerialAttestation:
        client = await self._client_ready()
        return await client.serial_attest(anchor_block_hash_hex, miner_hotkey, timeout_s=self._timeouts.attest_s)

    async def sign_nonce(self, nonce_hex: str, validator_hotkey: str) -> bytes:
        client = await self._client_ready()
        return await client.sign_nonce(nonce_hex, validator_hotkey)

    # ------------------------------------------------------------------ sessions

    async def start_session(self, lease_id: str, gateway_nonce: str, miner_hotkey: str) -> Receipt:
        """Fresh throwaway user (a reset screen); returns the START receipt."""
        client = await self._client_ready()
        started = await client.session_start(lease_id, gateway_nonce, miner_hotkey, timeout_s=self._timeouts.session_s)
        self._session = _Session(lease_id=lease_id, user_id=started.user_id, boot_id=self._boot_id or "")
        return started.receipt

    async def tick(self, lease_id: str, seq: int) -> Receipt:
        client = await self._client_ready()
        return await client.session_tick(lease_id, seq)

    async def end_session(self, lease_id: str) -> Receipt | None:
        """END receipt, or None when the phone has no open session (e.g. after a reboot). Idempotent."""
        client = await self._client_ready()
        try:
            receipt: Receipt | None = await client.session_end(lease_id, timeout_s=self._timeouts.session_s)
        except AgentError as exc:
            if exc.code != ERR_NO_SESSION:
                raise
            receipt = None
        self._session = None
        return receipt

    async def resume_session(self, lease_id: str) -> bool:
        """Adopt the session ``lease_id`` that is still open on the phone after a host restart: the agent's status
        must report it open on the boot this transport is connected to, with its throwaway user (a secondary user)
        in the foreground. Returns False otherwise; nothing changes on the phone either way."""
        await self._client_ready()
        connected_boot = self._boot_id
        status = await self._status()
        self._on_boot_id(status.boot_id)
        if status.open_lease_id != lease_id or status.current_user <= 0 or status.boot_id != connected_boot:
            return False
        self._session = _Session(lease_id=lease_id, user_id=status.current_user, boot_id=status.boot_id)
        log.info("%s resumed a running session", self._label, extra={"event": "session_resumed",
                                                                    "lease_id": lease_id})
        return True

    # ------------------------------------------------------------------ actions

    async def perform(self, action: Action, timeout_s: float | None = None) -> ActionResult:
        """Run one renter action in the open session within ``timeout_s`` (None: the default deadline of the
        action type). Never raises for action errors; a missed deadline answers ``TIMEOUT``."""
        started = time.monotonic()
        deadline_s = _deadline_s(action, timeout_s, self._timeouts.action_s)
        try:
            async with asyncio.timeout(deadline_s):
                await self._check_session()
                if self._spec.action_latency_ms:
                    await asyncio.sleep(self._spec.action_latency_ms / 1000)
                result = await asyncio.to_thread(self.screen.perform, action)
        except _NotInSession as exc:
            return _failure(action.action, started, ActionError.NOT_IN_SESSION, str(exc))
        except TimeoutError:
            return _failure(action.action, started, ActionError.TIMEOUT, f"no result within {deadline_s:g} s")
        except (AgentClientError, SimPhoneError) as exc:
            log.warning("%s %s failed: %s", self._label, action.action.value, exc)
            return _failure(action.action, started, ActionError.DEVICE_ERROR, str(exc))
        return result.model_copy(update={"latency_ms": _elapsed_ms(started)})

    async def frame(self, max_size: int = 720, quality: int = 60) -> bytes:
        """Current screen as JPEG. Only while a session is open (never user 0's screen).

        Raises:
            SimPhoneError: outside a session (a :class:`~spare.phones.transport.PhoneError`).
        """
        if self._session is None:
            raise SimPhoneError("no open session")
        return await asyncio.to_thread(self.screen.frame, max_size, quality)

    async def _check_session(self) -> None:
        session = self._session
        if session is None:
            raise _NotInSession("no session is open on this phone")
        status = await self._status()
        self._on_boot_id(status.boot_id)
        if self._session is None or status.open_lease_id != session.lease_id or status.current_user != session.user_id:
            self._session = None
            log.warning("%s session is no longer in the foreground", self._label,
                        extra={"event": "session_lost", "lease_id": session.lease_id})
            raise _NotInSession("the session is no longer active on the phone")


def build_sim_phones(specs: Iterable[SimPhoneSpec], state_dir: Path | None, *, ca: SimCA | None = None,
                     clock: Clock | None = None, timeouts: SimPhoneTimeouts | None = None,
                     fetch: PageFetch | None = None) -> list[SimPhone]:
    """Simulated phones for a miner host.

    Each phone keeps its ``K_id`` under ``state_dir/sim-<index>`` (in memory when ``state_dir`` is None). The
    attestation chains come from ``ca``; by default the sim CA in ``state_dir/simca`` is loaded or created (a
    fresh in-memory CA without a state dir). Validators must pin that CA's root (``SimCA.root_spki_sha256``).
    Phone indexes must be unique. ``fetch`` loads the check pages the browsers open (default: over HTTP,
    :func:`~spare.phones.sim.screen.fetch_page`).
    """
    spec_list = list(specs)
    indexes = [spec.index for spec in spec_list]
    if len(set(indexes)) != len(indexes):
        raise ValueError("simulated phone indexes must be unique")
    if ca is None:
        ca = SimCA.load_or_create(state_dir / SIM_CA_DIR) if state_dir is not None else SimCA.generate()
    phones = []
    for spec in spec_list:
        phone_dir = state_dir / f"sim-{spec.index}" if state_dir is not None else None
        agent = SimAgent(spec, ca, state_dir=phone_dir, clock=clock, fetch=fetch)
        phones.append(SimPhone(agent, timeouts=timeouts))
    log.info("built %d simulated phones", len(phones))
    return phones


def _deadline_s(action: Action, timeout_s: float | None, default_s: float) -> float:
    """The caller's ``timeout_s`` when given (non-positive = already expired), else the per-type default."""
    if timeout_s is not None:
        return max(0.0, float(timeout_s))
    return ACTION_TIMEOUT_MS.get(action.action, int(default_s * 1000)) / 1000


def _elapsed_ms(started: float) -> int:
    return max(0, int((time.monotonic() - started) * 1000))


def _failure(action: ActionType, started: float, code: ActionError, message: str) -> ActionResult:
    return ActionResult(ok=False, action=action, latency_ms=_elapsed_ms(started), error_code=code,
                        error=message[:MAX_ERROR_CHARS])


def _flag(value: bool) -> str:
    """A boolean for ``PhoneCapabilities.extra``."""
    return "true" if value else "false"
