"""A real phone on USB or Wi-Fi adb: :class:`AdbPhone` implements :class:`~spare.phones.transport.PhoneTransport`.

Keys and sessions go through the on-phone agent app (``network.spare.agent``) over ``adb forward tcp:0
localabstract:spare-agent`` with a pipelined :class:`~spare.phones.agent_client.AgentClient`. Renter actions
go through adb (``screencap``, ``input``, ``uiautomator``, ``am``, ``pm``, ``install``), each a separate
subprocess with a per-action deadline. So a nonce signature never waits behind a long action, and two
actions never share a process.

Before every action the phone's agent is asked for its status: the action runs only while the lease's
throwaway user is in the foreground on the same boot. A reboot (new ``boot_id``) or a session the agent no
longer reports drops the session and answers ``not_in_session``, so a renter can never act on user 0.

The agent's abstract socket name can be taken by any app when the agent is not listening, so whatever answers is
not trusted by its ``hello``: once the identity chain is known (:meth:`AdbPhone.identity_chain`), the agent proves
after every connect that it holds ``K_id`` by signing a fresh nonce (``sign_nonce`` bound to the miner hotkey),
checked against the chain's leaf key. A peer that cannot is disconnected and the phone counts as unreachable. After a
host restart the host hands back the identity it enrolled before (:meth:`AdbPhone.expect_identity`, pinned per
:attr:`AdbPhone.pin_key`), so an app that answers first with an identity of its own is refused, not enrolled.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import re
import secrets
import socket
import tempfile
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

import httpx
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pydantic import ValidationError

from ..attestation.bundle import verify_nonce_signature
from ..protocol.agent import AGENT_PACKAGE, AGENT_SOCKET_NAME, ERR_NO_SESSION, ERR_NOT_ENROLLED
from ..protocol.attest import device_pub_from_spki
from ..protocol.common import b64e, slugify
from ..protocol.devices import DeviceSpec, SecurityLevel
from ..protocol.leases import (
    ACTION_TIMEOUT_MS,
    Action,
    ActionError,
    ActionResult,
    ActionType,
    AppInfo,
    Button,
    DoubleTapAction,
    InstallApkAction,
    LaunchAppAction,
    ListAppsAction,
    ListElementsAction,
    LongPressAction,
    OpenUrlAction,
    PressButtonAction,
    ScreenshotAction,
    StopAppAction,
    SwipeAction,
    SwipeDirection,
    TapAction,
    TypeTextAction,
)
from ..protocol.receipts import Receipt
from .adbtool import Adb, AdbDeviceGoneError, AdbError, DeviceState
from .agent_client import AgentClient, AgentClientError, AgentError, AgentHello
from .imaging import ImageError, screen_to_jpeg
from .transport import PhoneCapabilities, PhoneError, PhoneHealth, SerialAttestation
from .uitree import UiTree, UiTreeError, parse_dump

log = logging.getLogger(__name__)

AGENT_FORWARD_TARGET = f"localabstract:{AGENT_SOCKET_NAME}"
DEFAULT_MAX_APK_BYTES = 256 * 1024 * 1024
MAX_REDIRECTS = 5
MAX_ERROR_CHARS = 500
APK_MAGIC = b"PK\x03\x04"

# android.view.KeyEvent codes for the renter buttons.
KEYCODES: dict[Button, int] = {
    Button.HOME: 3,
    Button.BACK: 4,
    Button.ENTER: 66,
    Button.RECENTS: 187,  # KEYCODE_APP_SWITCH
    Button.VOLUME_UP: 24,
    Button.VOLUME_DOWN: 25,
}

_COMPONENT = re.compile(r"^([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)/([A-Za-z0-9_.$]+)$")
_INSTALL_FAILURE = re.compile(r"Failure \[([^\]]{1,200})\]")
_PRINTABLE_ASCII = re.compile(r"^[\x20-\x7e]+$")

Connector = Callable[[int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]
Resolver = Callable[[str], Awaitable[list[str]]]


class AdbPhoneError(PhoneError):
    """The phone cannot be used right now (adb state, agent connection, or an implausible spec)."""


@dataclass(frozen=True)
class AdbPhoneTimeouts:
    """Deadlines in seconds. ``action_s`` is the default per-action deadline (``Timing.action_timeout_s``);
    install_apk and list_elements use :data:`~spare.protocol.leases.ACTION_TIMEOUT_MS`."""

    action_s: float = 15.0
    agent_s: float = 10.0  # quick agent ops: hello, identity, sign_nonce, session_tick
    session_s: float = 60.0  # session_start / session_end: user creation and switching
    attest_s: float = 60.0  # enroll / serial_attest: hardware key generation
    status_s: float = 3.0  # agent status (health and the per-action session check)
    adb_s: float = 15.0  # adb housekeeping: get-state, forward, getprop


@dataclass(frozen=True)
class _Session:
    lease_id: str
    user_id: int
    boot_id: str


@dataclass(frozen=True)
class _Identity:
    """The enrolled ``K_id`` the agent must prove it holds after every connect."""

    spki_der: bytes
    device_pub: str
    miner_hotkey: str


class _ActionFailed(Exception):
    def __init__(self, code: ActionError, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def encode_input_text(text: str) -> list[str]:
    """Arguments for consecutive ``input text`` calls that type ``text`` exactly.

    ``input text`` turns every ``%s`` into a space and offers no escape for a literal ``%s``. Spaces are
    therefore sent as ``%s`` and the text is split between a literal ``%`` and a following literal ``s``.
    Only printable ASCII can be typed this way (``input`` maps characters through the virtual keyboard's
    key character map); anything else raises :class:`ValueError`.
    """
    if not _PRINTABLE_ASCII.match(text):
        raise ValueError("adb input can type printable ASCII only")
    chunks: list[str] = []
    current: list[str] = []
    previous = ""
    for char in text:
        if char == "s" and previous == "%":
            chunks.append("".join(current))
            current = []
        current.append("%s" if char == " " else char)
        previous = char
    chunks.append("".join(current))
    return chunks


def swipe_points(direction: SwipeDirection, width: int, height: int) -> tuple[int, int, int, int]:
    """Finger path for a direction swipe on a ``width`` x ``height`` screen. ``up`` moves the finger up
    (content scrolls towards the end), as in mobile-mcp."""
    cx, cy = width // 2, height // 2
    top, bottom = height * 3 // 10, height * 7 // 10
    left, right = width * 2 // 10, width * 8 // 10
    return {
        SwipeDirection.UP: (cx, bottom, cx, top),
        SwipeDirection.DOWN: (cx, top, cx, bottom),
        SwipeDirection.LEFT: (right, cy, left, cy),
        SwipeDirection.RIGHT: (left, cy, right, cy),
    }[direction]


async def _default_connector(port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.open_connection("127.0.0.1", port)


async def _default_resolver(host: str) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


class AdbPhone:
    """One Android phone driven over adb plus the Spare agent app."""

    def __init__(
        self,
        serial: str,
        *,
        adb_path: str = "adb",
        timeouts: AdbPhoneTimeouts | None = None,
        adb: Adb | None = None,
        connector: Connector | None = None,
        http_transport: httpx.AsyncBaseTransport | None = None,
        resolver: Resolver | None = None,
        max_apk_bytes: int = DEFAULT_MAX_APK_BYTES,
    ) -> None:
        self._timeouts = timeouts or AdbPhoneTimeouts()
        self._adb = adb or Adb(serial, adb_path=adb_path, default_timeout_s=self._timeouts.adb_s)
        if self._adb.serial != serial:
            raise ValueError("adb client is bound to a different serial")
        self._serial = serial
        self._pin_key = hashlib.sha256(serial.encode()).hexdigest()
        self._label = "adb:" + self._pin_key[:10]  # logs never carry serials
        self._connector = connector or _default_connector
        self._http_transport = http_transport
        self._resolver = resolver or _default_resolver
        self._max_apk_bytes = max_apk_bytes
        self._open_lock = asyncio.Lock()
        self._client: AgentClient | None = None
        self._port: int | None = None
        self._hello: AgentHello | None = None
        self._boot_id: str | None = None
        self._abi: str | None = None
        self._session: _Session | None = None
        self._identity: _Identity | None = None
        self._expected_pub: str | None = None
        self._tree: UiTree | None = None
        self._display: tuple[int, int] | None = None

    # ------------------------------------------------------------------ connection

    @property
    def transport_id(self) -> str:
        """``adb:<serial>``. Never published or logged."""
        return f"adb:{self._serial}"

    @property
    def boot_id(self) -> str | None:
        """Boot id last reported by the agent."""
        return self._boot_id

    @property
    def pin_key(self) -> str:
        """SHA-256 hex of the serial: the key the host pins this phone's identity under (never the serial itself)."""
        return self._pin_key

    def expect_identity(self, device_pub: str) -> None:
        """From now on refuse an identity chain whose ``device_pub`` is not this one (the identity the host enrolled
        before it restarted)."""
        self._expected_pub = device_pub

    async def open(self) -> None:
        """Forward the agent socket, connect and say hello. Idempotent; reconnects a dropped connection."""
        async with self._open_lock:
            if self._client is not None and not self._client.closed:
                return
            await self._teardown()
            try:
                state = await self._adb.get_state(timeout_s=self._timeouts.adb_s)
            except AdbError as exc:
                raise AdbPhoneError(f"adb is not responding: {exc}") from exc
            if state is not DeviceState.DEVICE:
                raise AdbPhoneError(f"adb device state is {state.value}")
            try:
                self._port = await self._adb.forward(AGENT_FORWARD_TARGET, timeout_s=self._timeouts.adb_s)
                client = await self._connect(self._port)
            except (AdbError, AgentClientError, OSError) as exc:
                await self._teardown()
                raise AdbPhoneError(f"cannot reach the agent: {exc}") from exc
            except BaseException:
                await self._teardown()
                raise
            self._client = client
            self._on_boot_id(self._hello.boot_id if self._hello else "")
            log.info("%s connected to agent", self._label)

    async def _connect(self, port: int) -> AgentClient:
        reader, writer = await asyncio.wait_for(self._connector(port), self._timeouts.agent_s)
        client = AgentClient(reader, writer, default_timeout_s=self._timeouts.agent_s, name=self._label)
        client.start()
        try:
            self._hello = await client.hello()
            if self._identity is not None:
                await self._prove(client, self._identity)
        except BaseException:
            await client.close()
            raise
        self._display = (self._hello.screen.width, self._hello.screen.height)
        return client

    async def _prove(self, agent: AgentClient, identity: _Identity) -> None:
        """The peer must sign a fresh nonce with ``K_id`` (an app squatting the socket name cannot).

        Raises:
            AdbPhoneError: no valid signature.
        """
        nonce = secrets.token_hex(32)
        try:
            signature = await agent.sign_nonce(nonce, identity.miner_hotkey)
        except AgentClientError as exc:
            raise AdbPhoneError(f"the agent did not prove the phone's identity key: {type(exc).__name__}") from exc
        if not verify_nonce_signature(identity.spki_der, nonce, identity.miner_hotkey, identity.device_pub, signature):
            log.error("%s: the agent's identity proof failed", self._label, extra={"event": "agent_unproven"})
            raise AdbPhoneError("the agent did not prove the phone's identity key")

    async def close(self) -> None:
        """Close the agent connection and remove the adb forward. Idempotent."""
        async with self._open_lock:
            await self._teardown()
            self._session = None
            self._tree = None

    async def _teardown(self) -> None:
        client, self._client = self._client, None
        if client is not None:
            await client.close()
        port, self._port = self._port, None
        if port is not None:
            try:
                await self._adb.remove_forward(port, timeout_s=self._timeouts.adb_s)
            except AdbError as exc:
                log.warning("%s could not remove agent forward: %s", self._label, exc)

    async def _agent(self) -> AgentClient:
        if self._client is None or self._client.closed:
            await self.open()
        if self._client is None:
            raise AdbPhoneError("agent is not connected")
        return self._client

    def _on_boot_id(self, boot_id: str) -> None:
        if not boot_id:
            return
        if self._boot_id is not None and boot_id != self._boot_id:
            log.warning("%s rebooted", self._label, extra={"event": "phone_rebooted"})
        self._boot_id = boot_id
        if self._session is not None and self._session.boot_id != boot_id:
            self._session = None
            self._tree = None

    # ------------------------------------------------------------------ description

    async def _hello_info(self) -> AgentHello:
        await self._agent()
        if self._hello is None:
            raise AdbPhoneError("agent hello missing")
        return self._hello

    async def spec(self) -> DeviceSpec:
        """Technical description from the agent's hello and ``ro.product.cpu.abi``."""
        hello = await self._hello_info()
        if self._abi is None:
            self._abi = await self._adb.getprop("ro.product.cpu.abi", timeout_s=self._timeouts.adb_s) or "unknown"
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
                abi=self._abi[:32],
            )
        except ValidationError as exc:
            raise AdbPhoneError(f"phone reports an unsupported spec: {exc.errors()[0]['msg']}") from exc

    async def capabilities(self) -> PhoneCapabilities:
        """Device-owner, ID-attestation and StrongBox flags from the agent's hello, plus its user-model flags
        (``headless_system_user``, ``multi_user``) in ``extra``."""
        hello = await self._hello_info()
        return PhoneCapabilities(
            device_owner=hello.device_owner,
            id_attestation=hello.id_attestation,
            strongbox=hello.strongbox,
            extra={"agent_version": hello.agent_version, "sdk_int": str(hello.sdk_int),
                   "headless_system_user": _flag(hello.headless_system_user), "multi_user": _flag(hello.multi_user)},
        )

    async def health(self) -> PhoneHealth:
        """Agent status. Never raises: an unreachable phone is ``online=False`` with a reason."""
        try:
            agent = await self._agent()
            status = await agent.status(timeout_s=self._timeouts.status_s)
        except (AdbPhoneError, AgentClientError, AdbError) as exc:
            return PhoneHealth(online=False, boot_id=self._boot_id or "", detail=str(exc)[:200])
        self._on_boot_id(status.boot_id)
        return PhoneHealth(
            online=True,
            boot_id=status.boot_id,
            battery_pct=status.battery_pct,
            charging=status.charging,
            temp_c=status.temp_c,
            thermal_status=status.thermal_status,
            open_lease_id=status.open_lease_id,
        )

    async def apply_policy(self) -> list[str]:
        """Ask the agent to re-apply its device-owner policy set (operator action)."""
        agent = await self._agent()
        return await agent.policy_apply(timeout_s=self._timeouts.session_s)

    # ------------------------------------------------------------------ keys

    async def identity_chain(self, miner_hotkey: str) -> list[bytes]:
        """The K_id chain; enrolls K_id for ``miner_hotkey`` when the phone has none yet. The agent proves that it
        holds the chain's key, here and after every later connect.

        Raises:
            AdbPhoneError: the leaf is not a certificate, its key is not the expected identity
                (:meth:`expect_identity`), or the agent cannot prove it holds it (the connection is closed).
        """
        agent = await self._agent()
        try:
            identity = await agent.identity()
        except AgentError as exc:
            if exc.code != ERR_NOT_ENROLLED:
                raise
            log.info("%s enrolling K_id", self._label)
            identity = await agent.enroll(miner_hotkey, timeout_s=self._timeouts.attest_s)
        enrolled = _identity_of(identity.identity_chain, miner_hotkey)
        if self._expected_pub is not None and enrolled.device_pub != self._expected_pub:
            log.error("%s: the agent answered with another identity than the phone's", self._label,
                      extra={"event": "phone_identity_mismatch"})
            await self.close()
            raise AdbPhoneError("the agent answered with another identity than the phone's enrolled one")
        try:
            await self._prove(agent, enrolled)
        except AdbPhoneError:
            await self.close()
            raise
        self._identity = enrolled
        return identity.identity_chain

    async def serial_attestation(self, anchor_block_hash_hex: str, miner_hotkey: str) -> SerialAttestation:
        """Phone-built bundle proof for one attestation period."""
        agent = await self._agent()
        return await agent.serial_attest(anchor_block_hash_hex, miner_hotkey, timeout_s=self._timeouts.attest_s)

    async def sign_nonce(self, nonce_hex: str, validator_hotkey: str) -> bytes:
        """K_id signature over the phone-built nonce preimage."""
        agent = await self._agent()
        return await agent.sign_nonce(nonce_hex, validator_hotkey)

    # ------------------------------------------------------------------ sessions

    async def start_session(self, lease_id: str, gateway_nonce: str, miner_hotkey: str) -> Receipt:
        """Create and switch to a throwaway user; returns the START receipt."""
        agent = await self._agent()
        started = await agent.session_start(lease_id, gateway_nonce, miner_hotkey, timeout_s=self._timeouts.session_s)
        self._session = _Session(lease_id=lease_id, user_id=started.user_id, boot_id=self._boot_id or "")
        self._tree = None
        log.info("%s session started", self._label, extra={"event": "session_started", "lease_id": lease_id})
        return started.receipt

    async def tick(self, lease_id: str, seq: int) -> Receipt:
        """The TICK receipt numbered ``seq`` of the open session (the last one again after a lost answer)."""
        agent = await self._agent()
        return await agent.session_tick(lease_id, seq)

    async def end_session(self, lease_id: str) -> Receipt | None:
        """END receipt, or None when the phone has no open session (e.g. after a reboot). Idempotent."""
        self._tree = None
        agent = await self._agent()
        try:
            receipt: Receipt | None = await agent.session_end(lease_id, timeout_s=self._timeouts.session_s)
        except AgentError as exc:
            if exc.code != ERR_NO_SESSION:
                raise
            receipt = None
        self._session = None
        log.info("%s session ended", self._label, extra={"event": "session_ended", "lease_id": lease_id})
        return receipt

    async def resume_session(self, lease_id: str) -> bool:
        """Adopt the session ``lease_id`` that is still open on the phone after a host restart: the agent's status
        must report it open on the boot this transport is connected to, with its throwaway user (a secondary user)
        in the foreground. Returns False otherwise; nothing changes on the phone either way."""
        agent = await self._agent()
        connected_boot = self._boot_id
        status = await agent.status(timeout_s=self._timeouts.status_s)
        self._on_boot_id(status.boot_id)
        if status.open_lease_id != lease_id or status.current_user <= 0 or status.boot_id != connected_boot:
            return False
        self._session = _Session(lease_id=lease_id, user_id=status.current_user, boot_id=status.boot_id)
        self._tree = None
        log.info("%s resumed a running session", self._label, extra={"event": "session_resumed",
                                                                    "lease_id": lease_id})
        return True

    # ------------------------------------------------------------------ actions

    async def perform(self, action: Action, timeout_s: float | None = None) -> ActionResult:
        """Run one renter action in the open session within ``timeout_s`` (None: the default deadline of the
        action type). Never raises for action errors; a missed deadline answers ``TIMEOUT``."""
        started = time.monotonic()
        deadline_s = action_deadline_s(action, timeout_s, self._timeouts.action_s)
        try:
            async with asyncio.timeout(deadline_s):
                session = await self._active_session()
                fields = await self._dispatch(action, session, deadline_s)
        except _ActionFailed as exc:
            return _failure(action.action, started, exc.code, exc.message)
        except TimeoutError:
            return _failure(action.action, started, ActionError.TIMEOUT, f"no result within {deadline_s:g} s")
        except AdbDeviceGoneError:
            return _failure(action.action, started, ActionError.DEVICE_ERROR, "the phone is not reachable over adb")
        except (AdbError, AgentClientError, AdbPhoneError) as exc:
            log.warning("%s %s failed: %s", self._label, action.action.value, exc)
            return _failure(action.action, started, ActionError.DEVICE_ERROR, str(exc))
        return ActionResult(ok=True, action=action.action, latency_ms=_elapsed_ms(started), **fields)

    async def frame(self, max_size: int = 720, quality: int = 60) -> bytes:
        """Current screen as JPEG for live streaming. Only while a session is open (never user 0's screen).

        Raises:
            AdbPhoneError: outside a session, or when the capture fails (a :class:`PhoneError`).
        """
        if self._session is None:
            raise AdbPhoneError("no open session")
        try:
            data = await self._adb.exec_out(["screencap"], timeout_s=self._timeouts.action_s)
        except AdbError as exc:
            raise AdbPhoneError(f"screen capture failed: {exc}") from exc
        try:
            jpeg = await asyncio.to_thread(screen_to_jpeg, data, max_size=max_size, quality=quality)
        except ImageError as exc:
            raise AdbPhoneError(f"screen capture failed: {exc}") from exc
        self._display = (jpeg.source_width, jpeg.source_height)
        return jpeg.data

    async def _active_session(self) -> _Session:
        session = self._session
        if session is None:
            raise _ActionFailed(ActionError.NOT_IN_SESSION, "no session is open on this phone")
        agent = await self._agent()
        status = await agent.status(timeout_s=self._timeouts.status_s)
        self._on_boot_id(status.boot_id)
        if (self._session is None or status.open_lease_id != session.lease_id
                or status.current_user != session.user_id):
            self._session = None
            self._tree = None
            log.warning("%s session is no longer in the foreground", self._label,
                        extra={"event": "session_lost", "lease_id": session.lease_id})
            raise _ActionFailed(ActionError.NOT_IN_SESSION, "the session is no longer active on the phone")
        return session

    async def _dispatch(self, action: Action, session: _Session, deadline_s: float) -> dict[str, Any]:
        match action:
            case ScreenshotAction():
                return await self._screenshot(action, deadline_s)
            case ListElementsAction():
                return await self._list_elements(deadline_s)
            case TapAction():
                return await self._tap(action, deadline_s)
            case LongPressAction():
                await self._input(["swipe", *_ints(action.x, action.y, action.x, action.y, action.duration_ms)],
                                  deadline_s)
                return {}
            case DoubleTapAction():
                tap = ["input", "tap", str(action.x), str(action.y)]
                await self._adb.shell_script([tap, tap], timeout_s=deadline_s)
                return {}
            case SwipeAction():
                return await self._swipe(action, deadline_s)
            case TypeTextAction():
                return await self._type_text(action, deadline_s)
            case PressButtonAction():
                await self._input(["keyevent", str(KEYCODES[action.button])], deadline_s)
                return {}
            case OpenUrlAction():
                return await self._open_url(action, session, deadline_s)
            case ListAppsAction():
                return await self._list_apps(session, deadline_s)
            case LaunchAppAction():
                return await self._launch_app(action, session, deadline_s)
            case StopAppAction():
                return await self._stop_app(action, session, deadline_s)
            case InstallApkAction():
                return await self._install_apk(action, session, deadline_s)
        raise _ActionFailed(ActionError.INVALID_ARGS, f"unsupported action {action.action.value}")

    async def _input(self, args: list[str], deadline_s: float) -> None:
        await self._adb.shell(["input", *args], timeout_s=deadline_s)

    async def _screenshot(self, action: ScreenshotAction, deadline_s: float) -> dict[str, Any]:
        data = await self._adb.exec_out(["screencap"], timeout_s=deadline_s)
        try:
            jpeg = await asyncio.to_thread(screen_to_jpeg, data, max_size=action.max_size, quality=action.quality)
        except ImageError as exc:
            raise _ActionFailed(ActionError.DEVICE_ERROR, f"screen capture failed: {exc}") from exc
        self._display = (jpeg.source_width, jpeg.source_height)
        return {"screenshot": jpeg.meta(), "image_jpeg_b64": b64e(jpeg.data)}

    async def _list_elements(self, deadline_s: float) -> dict[str, Any]:
        output = await self._adb.exec_out(["uiautomator", "dump", "/dev/tty"], timeout_s=deadline_s)
        try:
            tree = await asyncio.to_thread(parse_dump, output)
        except UiTreeError as exc:
            raise _ActionFailed(ActionError.DEVICE_ERROR, f"UI dump failed: {exc}") from exc
        self._tree = tree
        return {"elements": tree.elements}

    async def _tap(self, action: TapAction, deadline_s: float) -> dict[str, Any]:
        if action.ref is not None:
            point = self._tree.resolve(action.ref) if self._tree is not None else None
            if point is None:
                raise _ActionFailed(ActionError.REF_NOT_FOUND,
                                    f"{action.ref} is not in the last list_elements result")
            await self._input(["tap", *_ints(*point)], deadline_s)
            return {"tapped": point}
        if action.x is None or action.y is None:
            raise _ActionFailed(ActionError.INVALID_ARGS, "tap needs x and y, or ref")
        await self._input(["tap", *_ints(action.x, action.y)], deadline_s)
        return {}

    async def _swipe(self, action: SwipeAction, deadline_s: float) -> dict[str, Any]:
        if action.direction is not None:
            width, height = self._display or (0, 0)
            if not width or not height:
                raise _ActionFailed(ActionError.DEVICE_ERROR, "screen size unknown")
            points = swipe_points(action.direction, width, height)
        else:
            x1, y1, x2, y2 = action.x1, action.y1, action.x2, action.y2
            if x1 is None or y1 is None or x2 is None or y2 is None:
                raise _ActionFailed(ActionError.INVALID_ARGS, "swipe needs a direction, or x1, y1, x2 and y2")
            points = (x1, y1, x2, y2)
        await self._input(["swipe", *_ints(*points, action.duration_ms)], deadline_s)
        return {}

    async def _type_text(self, action: TypeTextAction, deadline_s: float) -> dict[str, Any]:
        try:
            chunks = encode_input_text(action.text)
        except ValueError as exc:
            raise _ActionFailed(ActionError.INVALID_ARGS, str(exc)) from exc
        commands = [["input", "text", chunk] for chunk in chunks]
        if action.submit:
            commands.append(["input", "keyevent", str(KEYCODES[Button.ENTER])])
        await self._adb.shell_script(commands, timeout_s=deadline_s)
        return {}

    async def _am_start(self, args: list[str], deadline_s: float) -> None:
        result = await self._adb.shell(["am", "start", *args], timeout_s=deadline_s, check=False)
        output = (result.text + "\n" + result.error_text).strip()
        if "unable to resolve Intent" in output or "does not exist" in output:
            raise _ActionFailed(ActionError.APP_NOT_FOUND, "no app on the phone can handle this")
        if result.returncode != 0 or "Error" in output:
            line = next((ln for ln in output.splitlines() if "Error" in ln or "Exception" in ln), output[:200])
            raise _ActionFailed(ActionError.DEVICE_ERROR, f"activity not started: {line.strip()}")

    async def _open_url(self, action: OpenUrlAction, session: _Session, deadline_s: float) -> dict[str, Any]:
        await self._am_start(["--user", str(session.user_id), "-a", "android.intent.action.VIEW",
                              "-d", action.url], deadline_s)
        return {}

    async def _packages(self, session: _Session, flag: str, deadline_s: float) -> list[str]:
        result = await self._adb.shell(["pm", "list", "packages", "--user", str(session.user_id), flag],
                                       timeout_s=deadline_s)
        packages = []
        for line in result.text.splitlines():
            name = line.strip().removeprefix("package:")
            if line.strip().startswith("package:") and name and name != AGENT_PACKAGE:
                packages.append(name)
        return packages

    async def _list_apps(self, session: _Session, deadline_s: float) -> dict[str, Any]:
        third_party, system = await asyncio.gather(
            self._packages(session, "-3", deadline_s), self._packages(session, "-s", deadline_s)
        )
        user_installed = set(third_party)
        apps = [AppInfo(package=p, system=False) for p in third_party]
        apps += [AppInfo(package=p, system=True) for p in system if p not in user_installed]
        return {"apps": tuple(sorted(apps, key=lambda app: app.package))}

    async def _launch_app(self, action: LaunchAppAction, session: _Session, deadline_s: float) -> dict[str, Any]:
        _refuse_agent(action.package)
        user = str(session.user_id)
        result = await self._adb.shell(
            ["cmd", "package", "resolve-activity", "--brief", "--user", user, "-a", "android.intent.action.MAIN",
             "-c", "android.intent.category.LAUNCHER", action.package],
            timeout_s=deadline_s, check=False,
        )
        component = _launcher_component(result.text, action.package)
        if component is None:
            raise _ActionFailed(ActionError.APP_NOT_FOUND, f"{action.package} has no launcher activity")
        await self._am_start(["--user", user, "-a", "android.intent.action.MAIN", "-c",
                              "android.intent.category.LAUNCHER", "-n", component], deadline_s)
        return {}

    async def _stop_app(self, action: StopAppAction, session: _Session, deadline_s: float) -> dict[str, Any]:
        _refuse_agent(action.package)
        user = str(session.user_id)
        found = await self._adb.shell(["pm", "path", "--user", user, action.package], timeout_s=deadline_s,
                                      check=False)
        if found.returncode != 0 or "package:" not in found.text:
            raise _ActionFailed(ActionError.APP_NOT_FOUND, f"{action.package} is not installed")
        await self._adb.shell(["am", "force-stop", "--user", user, action.package], timeout_s=deadline_s)
        return {}

    async def _install_apk(self, action: InstallApkAction, session: _Session, deadline_s: float) -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix="spare-apk-") as tmp:
            path = Path(tmp) / "renter.apk"
            size = await self._download_apk(action.url, path)
            result = await self._adb.install(str(path), user=session.user_id, timeout_s=deadline_s)
        output = (result.text + "\n" + result.error_text).strip()
        failure = _INSTALL_FAILURE.search(output)
        if failure is not None:
            raise _ActionFailed(ActionError.INSTALL_FAILED, failure.group(1))
        if result.returncode != 0 or "Success" not in output:
            raise _ActionFailed(ActionError.INSTALL_FAILED, output.splitlines()[-1][:200] if output else "failed")
        return {"text": f"installed ({size} bytes)"}

    # ------------------------------------------------------------------ APK download

    async def _check_url(self, url: httpx.URL) -> None:
        if url.scheme != "https" or not url.host:
            raise _ActionFailed(ActionError.INVALID_ARGS, "APK URLs must be https")
        try:
            addresses = await self._resolver(url.host)
        except OSError as exc:
            raise _ActionFailed(ActionError.INSTALL_FAILED, f"cannot resolve {url.host}") from exc
        if not addresses:
            raise _ActionFailed(ActionError.INSTALL_FAILED, f"cannot resolve {url.host}")
        for address in addresses:
            if not ipaddress.ip_address(address.split("%", 1)[0]).is_global:
                raise _ActionFailed(ActionError.BLOCKED, "APK downloads from private addresses are not allowed")

    async def _download_apk(self, url_text: str, dest: Path) -> int:
        """Stream an APK over HTTPS into ``dest`` (size-capped, https-only redirects, public hosts only)."""
        url = httpx.URL(url_text)
        async with httpx.AsyncClient(transport=self._http_transport, follow_redirects=False,
                                     timeout=httpx.Timeout(30.0)) as client:
            for _ in range(MAX_REDIRECTS + 1):
                await self._check_url(url)
                try:
                    async with client.stream("GET", url) as response:
                        if response.is_redirect:
                            url = response.url.join(response.headers.get("location", ""))
                            continue
                        if response.status_code != 200:
                            raise _ActionFailed(ActionError.INSTALL_FAILED,
                                                f"download failed: HTTP {response.status_code}")
                        return await self._save_body(response, dest)
                except httpx.HTTPError as exc:
                    raise _ActionFailed(ActionError.INSTALL_FAILED, f"download failed: {type(exc).__name__}") from exc
        raise _ActionFailed(ActionError.INSTALL_FAILED, "download failed: too many redirects")

    async def _save_body(self, response: httpx.Response, dest: Path) -> int:
        too_big = _ActionFailed(ActionError.INSTALL_FAILED, f"APK is larger than {self._max_apk_bytes} bytes")
        declared = response.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > self._max_apk_bytes:
            raise too_big
        size = 0
        head = b""
        handle: BinaryIO = await asyncio.to_thread(dest.open, "wb")
        try:
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > self._max_apk_bytes:
                    raise too_big
                if len(head) < len(APK_MAGIC):
                    head += chunk[: len(APK_MAGIC) - len(head)]
                await asyncio.to_thread(handle.write, chunk)
        finally:
            await asyncio.to_thread(handle.close)
        if head != APK_MAGIC:
            raise _ActionFailed(ActionError.INSTALL_FAILED, "download is not an APK")
        return size


def _ints(*values: int) -> list[str]:
    return [str(int(v)) for v in values]


def _refuse_agent(package: str) -> None:
    if package == AGENT_PACKAGE:
        raise _ActionFailed(ActionError.BLOCKED, "the Spare agent cannot be controlled by renters")


def _launcher_component(output: str, package: str) -> str | None:
    """The ``pkg/activity`` line of ``cmd package resolve-activity --brief`` output, if it belongs to
    ``package``."""
    for line in reversed(output.strip().splitlines()):
        match = _COMPONENT.match(line.strip())
        if match is not None:
            return line.strip() if match.group(1) == package else None
    return None


def action_deadline_s(action: Action, timeout_s: float | None, default_s: float) -> float:
    """Deadline of one action: the caller's ``timeout_s`` when given, else the per-type default
    (:data:`~spare.protocol.leases.ACTION_TIMEOUT_MS`) or ``default_s``. A non-positive ``timeout_s`` is
    already expired (the action answers ``TIMEOUT``)."""
    if timeout_s is not None:
        return max(0.0, float(timeout_s))
    return ACTION_TIMEOUT_MS.get(action.action, int(default_s * 1000)) / 1000


def _elapsed_ms(started: float) -> int:
    return max(0, int((time.monotonic() - started) * 1000))


def _failure(action: ActionType, started: float, code: ActionError, message: str) -> ActionResult:
    return ActionResult(ok=False, action=action, latency_ms=_elapsed_ms(started), error_code=code,
                        error=message[:MAX_ERROR_CHARS])


def _identity_of(chain: list[bytes], miner_hotkey: str) -> _Identity:
    """The leaf key of a ``K_id`` chain, which the agent must prove it holds."""
    try:
        leaf = x509.load_der_x509_certificate(chain[0]) if chain else None
    except ValueError:
        leaf = None
    if leaf is None:
        raise AdbPhoneError("the identity chain's leaf is not a DER certificate")
    spki = leaf.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return _Identity(spki_der=spki, device_pub=device_pub_from_spki(spki), miner_hotkey=miner_hotkey)


def _flag(value: bool) -> str:
    """A boolean for ``PhoneCapabilities.extra``."""
    return "true" if value else "false"

