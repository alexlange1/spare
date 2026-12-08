"""SimAgent: the Python reference implementation of the phone agent protocol (:mod:`spare.protocol.agent`).

It plays the on-phone agent app for a simulated phone and speaks the same JSON-lines protocol over any asyncio
stream pair: an in-memory pipe (:meth:`SimAgent.connect`, what :class:`~spare.phones.sim.phone.SimPhone` uses)
or a loopback TCP socket (:meth:`SimAgent.serve_tcp`, for driving it like ``adb forward``).

What it simulates, configured by a :class:`~spare.config.SimPhoneSpec`:

* ``K_id``: a software EC P-256 key, enrolled with a chain from the Spare simulation CA
  (:class:`~spare.attestation.simca.SimCA`) and persisted under an optional state directory, so ``device_pub``
  survives restarts. ``K_ser``: a fresh key per ``serial_attest``, discarded after use.
* Chains honour the spec: trust root (``sim`` or ``untrusted``), security level, bootloader lock, verified
  boot, patch level, ID attestation, model, brand, manufacturer and the serial (explicit, or derived from
  ``seed`` and ``index``, see :func:`derive_serial`).
* Every signed preimage is built here from typed arguments with the :mod:`spare.protocol` functions; there is
  no "sign these bytes" op.
* Receipts per :mod:`spare.protocol.receipts`: ``served_ms`` from a monotonic clock, ``t_ms`` from the phone's
  wall clock shifted by ``clock_skew_ms``. One open session at a time. ``session_tick`` names the seq it wants, so
  a tick whose answer was lost is sent again instead of skipped.
* Faults from the seed: ``session_fail_rate`` makes ``session_start`` fail (``internal``), ``nonce_drop_rate``
  makes ``sign_nonce`` never answer (the host sees a timeout). ``reboot_every_s`` reboots the phone: a new
  ``boot_id``, the open session is lost and every connection drops.

Like the Android agent, slow or state-changing ops (enroll, serial_attest, session_start, session_end,
policy_apply) run one at a time; reads, nonce signatures and ticks never wait behind them.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import random
import re
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from ...attestation.simca import ChainOptions, SimCA, SimDevice
from ...config import SimPhoneSpec
from ...crypto import p256
from ...protocol.agent import (
    AGENT_PROTOCOL,
    ERR_ALREADY_ENROLLED,
    ERR_BAD_ARGS,
    ERR_INTERNAL,
    ERR_NO_SESSION,
    ERR_NOT_ENROLLED,
    ERR_SESSION_OPEN,
    ERR_UNSUPPORTED,
    MAX_LINE_BYTES,
)
from ...protocol.attest import bundle_preimage, enroll_challenge, nonce_preimage, serial_challenge
from ...protocol.common import HEX64_PATTERN, LEASE_ID_PATTERN, MAX_SAFE_INT, b64e
from ...protocol.devices import SecurityLevel
from ...protocol.receipts import Receipt, ReceiptBody, ReceiptKind, receipt_preimage
from ..agent_client import memory_pipe
from .keystore import DeviceFingerprint, SimKeyStore, StoredIdentity
from .screen import PageFetch, SimScreen

log = logging.getLogger(__name__)

AGENT_VERSION = "1.0.0-sim"
FIRST_SESSION_USER_ID = 10  # Android numbers secondary users from 10 and never reuses an id
SIM_POLICIES = (
    "affiliation", "setting:adb_enabled", "setting:stay_on_while_plugged_in", "private_dns",
    "system_update_window", "keyguard_disabled", "vpn:always_on", "restriction:no_factory_reset",
    "restriction:no_safe_boot", "restriction:no_add_user", "restriction:no_usb_file_transfer",
    "restriction:no_sms", "restriction:no_camera", "restriction:no_unmute_microphone",
)
EXCLUSIVE_OPS = frozenset({"enroll", "serial_attest", "session_start", "session_end", "policy_apply"})
_READ_CHUNK = 64 * 1024
_HEX64 = re.compile(HEX64_PATTERN)
_LEASE_ID = re.compile(LEASE_ID_PATTERN)
_SS58 = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{46,50}$")
_TOP_LEVEL_KEYS = frozenset({"id", "op", "args"})
_NO_REPLY = object()


class SimAgentError(RuntimeError):
    """The simulated agent cannot be used as configured."""


class Clock(Protocol):
    """True time sources of the simulation (the agent adds the spec's ``clock_skew_ms`` to ``wall_ms``)."""

    def wall_ms(self) -> int: ...

    def monotonic_ms(self) -> int: ...


class SystemClock:
    """The host's real clocks."""

    def wall_ms(self) -> int:
        return time.time_ns() // 1_000_000

    def monotonic_ms(self) -> int:
        return time.monotonic_ns() // 1_000_000


def derive_serial(spec: SimPhoneSpec) -> str:
    """The phone's serial: ``spec.serial`` if set (equal serials on two miners make a clone), otherwise
    ``SIM`` + 13 upper-case hex characters derived from ``seed`` and ``index``."""
    if spec.serial is not None:
        return spec.serial
    digest = hashlib.sha256(f"spare/sim-serial/v1|{spec.seed}|{spec.index}".encode()).hexdigest()
    return "SIM" + digest[:13].upper()


def _rng(spec: SimPhoneSpec, label: str) -> random.Random:
    seed = hashlib.sha256(f"spare/sim-{label}/v1|{spec.seed}|{spec.index}".encode()).digest()
    return random.Random(int.from_bytes(seed, "big"))  # noqa: S311 - fault injection, not cryptography


class _OpError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class _ProtocolViolation(Exception):
    """A request line without a usable id: there is nothing to answer, so the connection is closed."""


class _Args:
    """Validated access to a request's ``args`` (violations become ``bad_args``)."""

    def __init__(self, fields: dict[str, Any]) -> None:
        self._fields = fields

    def string(self, name: str, pattern: re.Pattern[str]) -> str:
        value = self._fields.get(name)
        if not isinstance(value, str):
            raise _OpError(ERR_BAD_ARGS, f"{name} must be a string")
        if not pattern.match(value):
            raise _OpError(ERR_BAD_ARGS, f"{name} has the wrong format")
        return value

    def boolean(self, name: str, default: bool) -> bool:
        value = self._fields.get(name, default)
        if not isinstance(value, bool):
            raise _OpError(ERR_BAD_ARGS, f"{name} must be a boolean")
        return value

    def integer(self, name: str, minimum: int) -> int:
        value = self._fields.get(name)
        if not isinstance(value, int) or isinstance(value, bool) or not minimum <= value <= MAX_SAFE_INT:
            raise _OpError(ERR_BAD_ARGS, f"{name} must be an integer >= {minimum}")
        return value


Handler = Callable[[_Args], Awaitable[object]]


@dataclass(frozen=True)
class _OpSpec:
    exclusive: bool
    arg_names: frozenset[str]
    handler: Handler


@dataclass
class _Session:
    """The open session and its receipt sequencer (mirrors the Kotlin ``ReceiptSequencer``)."""

    lease_id: str
    gateway_nonce: str
    miner_hotkey: str
    device_pub: str
    user_id: int
    start_mono_ms: int
    start_t_ms: int
    next_seq: int = 0
    last_t_ms: int = 0
    last_served_ms: int = 0
    last_tick: Receipt | None = None  # sent again when the host asks for its seq (it lost the answer)


class _Connection:
    """One client connection: serialized writes and the request tasks running for it."""

    def __init__(self, writer: asyncio.StreamWriter) -> None:
        self.writer = writer
        self.lock = asyncio.Lock()
        self.tasks: set[asyncio.Task[None]] = set()
        self.closed = False

    async def send(self, payload: dict[str, Any]) -> None:
        line = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"
        async with self.lock:
            if self.closed:
                return
            try:
                self.writer.write(line)
                await self.writer.drain()
            except (ConnectionError, OSError):
                self.abort()

    def abort(self) -> None:
        """Drop the connection now (as a reboot or a protocol violation does)."""
        if self.closed:
            return
        self.closed = True
        for task in list(self.tasks):
            if task is not asyncio.current_task():
                task.cancel()
        self.writer.close()


class SimAgent:
    """A simulated phone's agent. Create it, then :meth:`connect` (or :meth:`serve` / :meth:`serve_tcp`)."""

    def __init__(self, spec: SimPhoneSpec, ca: SimCA, *, state_dir: Path | None = None,
                 clock: Clock | None = None, fetch: PageFetch | None = None) -> None:
        self._spec = spec
        self._ca = ca
        self._clock = clock or SystemClock()
        self._serial = derive_serial(spec)
        self._device = SimDevice.from_phone_spec(spec, self._serial)
        self._options = ChainOptions.from_phone_spec(spec)
        self._keystore = SimKeyStore(state_dir, DeviceFingerprint.of(spec.manufacturer, spec.brand, spec.model,
                                                                     self._serial))
        self._identity: StoredIdentity | None = self._keystore.load()
        self._session_rng = _rng(spec, "sessions")
        self._nonce_rng = _rng(spec, "nonces")
        self._battery = 60 + _rng(spec, "battery").randrange(40)
        self._screen = SimScreen(spec, wall_ms=self.wall_ms, battery_pct=self._battery, fetch=fetch)
        self._boot_id = str(uuid.uuid4())
        self._boots = 1
        self._session: _Session | None = None
        self._next_user_id = FIRST_SESSION_USER_ID
        self._exclusive = asyncio.Lock()
        self._connections: set[_Connection] = set()
        self._serve_tasks: set[asyncio.Task[None]] = set()
        self._reboot_task: asyncio.Task[None] | None = None
        self._ops: dict[str, _OpSpec] = {
            "hello": _OpSpec(False, frozenset(), self._hello),
            "enroll": _OpSpec(True, frozenset({"miner_hotkey", "force"}), self._enroll),
            "identity": _OpSpec(False, frozenset(), self._identity_op),
            "serial_attest": _OpSpec(True, frozenset({"anchor_block_hash_hex", "miner_hotkey"}), self._serial_attest),
            "sign_nonce": _OpSpec(False, frozenset({"nonce_hex", "validator_hotkey"}), self._sign_nonce),
            "session_start": _OpSpec(True, frozenset({"lease_id", "gateway_nonce", "miner_hotkey"}),
                                     self._session_start),
            "session_tick": _OpSpec(False, frozenset({"lease_id", "seq"}), self._session_tick),
            "session_end": _OpSpec(True, frozenset({"lease_id"}), self._session_end),
            "status": _OpSpec(False, frozenset(), self._status),
            "policy_apply": _OpSpec(True, frozenset(), self._policy_apply),
        }

    # ------------------------------------------------------------------ facts

    @property
    def spec(self) -> SimPhoneSpec:
        return self._spec

    @property
    def screen(self) -> SimScreen:
        """The phone's display (reset to a fresh user on session start, to the idle screen on session end)."""
        return self._screen

    @property
    def serial(self) -> str:
        """The attested serial. Private: never log or publish it."""
        return self._serial

    @property
    def boot_id(self) -> str:
        return self._boot_id

    @property
    def boots(self) -> int:
        """Number of boots so far (1 after construction)."""
        return self._boots

    @property
    def device_pub(self) -> str | None:
        """``device_pub`` of the enrolled ``K_id``, or None before enrollment."""
        return self._identity.device_pub if self._identity else None

    @property
    def open_lease_id(self) -> str | None:
        return self._session.lease_id if self._session else None

    def wall_ms(self) -> int:
        """The phone's wall clock in ms (true time plus ``clock_skew_ms``)."""
        return max(0, self._clock.wall_ms() + self._spec.clock_skew_ms)

    # ------------------------------------------------------------------ lifecycle

    def connect(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """A new in-memory connection to this agent; returns the client end. Needs a running event loop."""
        client_end, server_end = memory_pipe()
        task = asyncio.create_task(self.serve(*server_end), name=f"sim-agent-{self._spec.index}")
        self._serve_tasks.add(task)
        task.add_done_callback(self._serve_tasks.discard)
        self._ensure_reboot_timer()
        return client_end

    async def serve_tcp(self, host: str = "127.0.0.1", port: int = 0) -> asyncio.Server:
        """Listen on a loopback TCP port, like ``adb forward`` to the real agent. Loopback hosts only."""
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise SimAgentError("the simulated agent only listens on loopback addresses")
        self._ensure_reboot_timer()
        return await asyncio.start_server(self.serve, host, port)

    async def aclose(self) -> None:
        """Stop the reboot timer and drop every connection. The phone's state (key, session) is kept."""
        timer, self._reboot_task = self._reboot_task, None
        if timer is not None:
            timer.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await timer
        self._drop_connections()
        tasks = list(self._serve_tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    def reboot(self) -> None:
        """Simulate a reboot: a new ``boot_id``, the open session is lost (no END receipt), the screen returns to
        the idle user-0 screen and every connection drops. ``K_id`` survives."""
        self._boot_id = str(uuid.uuid4())
        self._boots += 1
        lost = self._session
        self._session = None
        self._screen.reset(idle=True)
        self._drop_connections()
        log.info("simulated phone sim:%d rebooted", self._spec.index,
                 extra={"event": "sim_reboot", "lease_id": lost.lease_id if lost else None})

    def _drop_connections(self) -> None:
        for connection in list(self._connections):
            connection.abort()

    def _ensure_reboot_timer(self) -> None:
        if self._spec.reboot_every_s is None or self._reboot_task is not None:
            return
        self._reboot_task = asyncio.create_task(self._reboot_loop(self._spec.reboot_every_s),
                                                name=f"sim-reboot-{self._spec.index}")

    async def _reboot_loop(self, every_s: float) -> None:
        while True:
            await asyncio.sleep(every_s)
            self.reboot()

    # ------------------------------------------------------------------ framing

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Serve one connection until it closes or violates the framing."""
        connection = _Connection(writer)
        self._connections.add(connection)
        try:
            await self._read_requests(reader, connection)
        except _ProtocolViolation as exc:
            log.warning("simulated agent closing a connection: %s", exc, extra={"event": "agent_protocol_error"})
        except (ConnectionError, OSError):
            pass
        finally:
            self._connections.discard(connection)
            connection.abort()

    async def _read_requests(self, reader: asyncio.StreamReader, connection: _Connection) -> None:
        buffer = bytearray()
        while not connection.closed:
            chunk = await reader.read(_READ_CHUNK)
            if not chunk:
                return
            buffer.extend(chunk)
            while (newline := buffer.find(b"\n")) >= 0:
                line = bytes(buffer[:newline])
                del buffer[: newline + 1]
                if len(line) > MAX_LINE_BYTES:
                    raise _ProtocolViolation("request line too long")
                if line.strip():
                    self._accept(line, connection)
            if len(buffer) > MAX_LINE_BYTES:
                raise _ProtocolViolation("request line too long")

    def _accept(self, line: bytes, connection: _Connection) -> None:
        try:
            request = json.loads(line)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _ProtocolViolation("request is not JSON") from exc
        if not isinstance(request, dict):
            raise _ProtocolViolation("request is not a JSON object")
        req_id = request.get("id")
        if not isinstance(req_id, int) or isinstance(req_id, bool) or not 0 <= req_id <= MAX_SAFE_INT:
            raise _ProtocolViolation("request has no valid id")
        task = asyncio.create_task(self._handle(req_id, request, connection))
        connection.tasks.add(task)
        task.add_done_callback(connection.tasks.discard)

    async def _handle(self, req_id: int, request: dict[str, Any], connection: _Connection) -> None:
        try:
            result = await self._run(request)
        except _OpError as exc:
            if exc.code == ERR_INTERNAL:
                log.warning("simulated agent op failed: %s", exc.detail)
            await connection.send({"id": req_id, "ok": False, "result": {"detail": exc.detail}, "error": exc.code})
            return
        except Exception:  # an op bug must answer `internal`, never kill the connection
            log.exception("simulated agent op crashed")
            await connection.send({"id": req_id, "ok": False, "result": {"detail": "crash"}, "error": ERR_INTERNAL})
            return
        if result is not _NO_REPLY:
            await connection.send({"id": req_id, "ok": True, "result": result, "error": None})

    async def _run(self, request: dict[str, Any]) -> object:
        unknown = set(request) - _TOP_LEVEL_KEYS
        if unknown:
            raise _OpError(ERR_BAD_ARGS, f"unknown request field {sorted(unknown)[0]}")
        op, args = request.get("op"), request.get("args", {})
        if not isinstance(op, str):
            raise _OpError(ERR_BAD_ARGS, "op must be a string")
        spec = self._ops.get(op)
        if spec is None:
            raise _OpError(ERR_UNSUPPORTED, "unknown op")
        if not isinstance(args, dict):
            raise _OpError(ERR_BAD_ARGS, "args must be an object")
        extra = set(args) - spec.arg_names
        if extra:
            raise _OpError(ERR_BAD_ARGS, f"unknown arg {sorted(extra)[0]}")
        if not spec.exclusive:
            return await spec.handler(_Args(args))
        async with self._exclusive:
            return await spec.handler(_Args(args))

    # ------------------------------------------------------------------ ops: device

    async def _hello(self, args: _Args) -> dict[str, Any]:
        spec = self._spec
        return {
            "protocol": AGENT_PROTOCOL,
            "agent_version": AGENT_VERSION,
            "sdk_int": spec.sdk_int,
            "manufacturer": spec.manufacturer,
            "brand": spec.brand,
            "model": spec.model,
            "device": self._device.device,
            "product": self._device.product,
            "android_release": spec.android_release,
            "os_patch_level": spec.patch_level,
            "device_owner": True,
            "id_attestation": spec.id_attestation,
            "strongbox": spec.security_level is SecurityLevel.STRONGBOX,
            "boot_id": self._boot_id,
            "screen": {"width": spec.screen.width, "height": spec.screen.height,
                       "density_dpi": spec.screen.density_dpi},
            "headless_system_user": False,  # a simulated phone, like every phone, is not in HSUM
            "multi_user": True,  # and supports the throwaway user of each lease
        }

    async def _status(self, args: _Args) -> dict[str, Any]:
        session = self._session
        return {
            "battery_pct": self._battery,
            "charging": True,
            "thermal_status": 0,
            "temp_c": 31.5,
            "current_user": session.user_id if session else 0,
            "users": [0, session.user_id] if session else [0],
            "boot_id": self._boot_id,
            "open_lease_id": session.lease_id if session else None,
        }

    async def _policy_apply(self, args: _Args) -> dict[str, Any]:
        return {"applied": list(SIM_POLICIES), "failed": []}

    # ------------------------------------------------------------------ ops: keys

    def _require_identity(self) -> StoredIdentity:
        if self._identity is None:
            raise _OpError(ERR_NOT_ENROLLED, "not_enrolled")
        return self._identity

    async def _enroll(self, args: _Args) -> dict[str, Any]:
        hotkey = args.string("miner_hotkey", _SS58)
        force = args.boolean("force", False)
        if self._identity is not None and not force:
            raise _OpError(ERR_ALREADY_ENROLLED, "already_enrolled")
        if self._session is not None:
            raise _OpError(ERR_SESSION_OPEN, "cannot replace the identity key during a session")
        identity = await asyncio.to_thread(self._new_identity, hotkey)
        await asyncio.to_thread(self._keystore.save, identity)
        self._identity = identity
        log.info("simulated phone sim:%d enrolled K_id", self._spec.index,
                 extra={"event": "sim_enrolled", "device_pub": identity.device_pub})
        return self._identity_result(identity)

    def _new_identity(self, miner_hotkey: str) -> StoredIdentity:
        key = p256.generate_private_key()
        chain = self._ca.make_identity_chain(key.public_key(), challenge=enroll_challenge(miner_hotkey),
                                             device=self._device, now=self._now(), options=self._options)
        return StoredIdentity(private_key=key, miner_hotkey=miner_hotkey, chain=tuple(chain))

    async def _identity_op(self, args: _Args) -> dict[str, Any]:
        return self._identity_result(self._require_identity())

    @staticmethod
    def _identity_result(identity: StoredIdentity) -> dict[str, Any]:
        return {"identity_chain_b64": [b64e(cert) for cert in identity.chain], "device_pub": identity.device_pub}

    async def _serial_attest(self, args: _Args) -> dict[str, Any]:
        anchor = args.string("anchor_block_hash_hex", _HEX64)
        hotkey = args.string("miner_hotkey", _SS58)
        identity = self._require_identity()
        chain, signature = await asyncio.to_thread(self._serial_proof, identity, anchor, hotkey)
        return {"serial_chain_b64": [b64e(cert) for cert in chain], "identity_sig_b64": b64e(signature)}

    def _serial_proof(self, identity: StoredIdentity, anchor: str, hotkey: str) -> tuple[list[bytes], bytes]:
        serial_key = p256.generate_private_key()  # K_ser: never stored, only its certificate leaves the phone
        challenge = serial_challenge(anchor, hotkey, identity.spki_der)
        chain = self._ca.make_serial_chain(serial_key.public_key(), challenge=challenge, device=self._device,
                                           now=self._now(), options=self._options)
        serial_spki = p256.spki_der_of(serial_key.public_key())
        signature = p256.sign(identity.private_key, bundle_preimage(anchor, hotkey, serial_spki))
        return chain, signature

    async def _sign_nonce(self, args: _Args) -> object:
        nonce = args.string("nonce_hex", _HEX64)
        validator = args.string("validator_hotkey", _SS58)
        identity = self._require_identity()
        if self._nonce_rng.random() < self._spec.nonce_drop_rate:
            log.debug("simulated phone sim:%d drops a nonce", self._spec.index)
            return _NO_REPLY
        signature = p256.sign(identity.private_key, nonce_preimage(nonce, validator, identity.device_pub))
        return {"sig_b64": b64e(signature)}

    # ------------------------------------------------------------------ ops: sessions

    async def _session_start(self, args: _Args) -> dict[str, Any]:
        lease_id = args.string("lease_id", _LEASE_ID)
        gateway_nonce = args.string("gateway_nonce", _HEX64)
        hotkey = args.string("miner_hotkey", _SS58)
        identity = self._require_identity()
        if self._session is not None:
            raise _OpError(ERR_SESSION_OPEN, "session_open")
        if self._session_rng.random() < self._spec.session_fail_rate:
            raise _OpError(ERR_INTERNAL, "create_user_failed")
        user_id = self._next_user_id
        self._next_user_id += 1
        now = self.wall_ms()
        session = _Session(lease_id=lease_id, gateway_nonce=gateway_nonce, miner_hotkey=hotkey,
                           device_pub=identity.device_pub, user_id=user_id,
                           start_mono_ms=self._clock.monotonic_ms(), start_t_ms=now, last_t_ms=now)
        receipt = self._issue(session, identity, ReceiptKind.START, now, 0)
        self._session = session
        self._screen.reset()
        log.info("simulated phone sim:%d session started", self._spec.index,
                 extra={"event": "session_started", "lease_id": lease_id})
        return {"user_id": user_id, "receipt": receipt.model_dump(mode="json")}

    def _open_session(self, lease_id: str) -> tuple[_Session, StoredIdentity]:
        session = self._session
        if session is None or session.lease_id != lease_id or self._identity is None:
            raise _OpError(ERR_NO_SESSION, "no_session")
        return session, self._identity

    async def _session_tick(self, args: _Args) -> dict[str, Any]:
        session, identity = self._open_session(args.string("lease_id", _LEASE_ID))
        seq = args.integer("seq", 1)
        if seq == session.next_seq:
            receipt = session.last_tick = self._next_receipt(session, identity, ReceiptKind.TICK)
        elif session.last_tick is not None and seq == session.last_tick.body.seq:
            receipt = session.last_tick
        else:
            raise _OpError(ERR_BAD_ARGS, "seq is neither the next receipt nor the last tick")
        return {"receipt": receipt.model_dump(mode="json")}

    async def _session_end(self, args: _Args) -> dict[str, Any]:
        session, identity = self._open_session(args.string("lease_id", _LEASE_ID))
        receipt = self._next_receipt(session, identity, ReceiptKind.END)
        self._session = None
        self._screen.reset(idle=True)
        log.info("simulated phone sim:%d session ended, served %d ms", self._spec.index, receipt.body.served_ms,
                 extra={"event": "session_ended", "lease_id": session.lease_id})
        return {"receipt": receipt.model_dump(mode="json")}

    def _next_receipt(self, session: _Session, identity: StoredIdentity, kind: ReceiptKind) -> Receipt:
        served = max(session.last_served_ms, self._clock.monotonic_ms() - session.start_mono_ms)
        t_ms = max(self.wall_ms(), session.last_t_ms, session.start_t_ms + served)
        return self._issue(session, identity, kind, t_ms, served)

    def _issue(self, session: _Session, identity: StoredIdentity, kind: ReceiptKind, t_ms: int,
               served_ms: int) -> Receipt:
        body = ReceiptBody(kind=kind, lease_id=session.lease_id, device_pub=session.device_pub,
                           miner_hotkey=session.miner_hotkey, seq=session.next_seq, t_ms=t_ms, served_ms=served_ms,
                           gateway_nonce=session.gateway_nonce)
        signature = p256.sign(identity.private_key, receipt_preimage(body))
        session.next_seq += 1
        session.last_t_ms, session.last_served_ms = t_ms, served_ms
        return Receipt(body=body, sig=b64e(signature))

    # ------------------------------------------------------------------ helpers

    def _now(self) -> datetime:
        return datetime.fromtimestamp(self.wall_ms() / 1000, tz=UTC)
