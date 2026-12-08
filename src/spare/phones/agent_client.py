"""Host-side client for the phone agent protocol (:mod:`spare.protocol.agent`).

:class:`AgentClient` speaks JSON lines over any asyncio ``(StreamReader, StreamWriter)`` pair: the ``adb
forward`` TCP socket to the Android agent app, or an in-memory pipe (:func:`memory_pipe`) to the Python
SimAgent. Requests are pipelined: every call gets its own id, responses are matched by id and may arrive in
any order, so a quick ``sign_nonce`` never waits behind a slow ``session_start``.

Every op has a typed method that validates the result and returns parsed values (DER bytes, :class:`Receipt`
models, dataclasses). An error response raises :class:`AgentError` carrying the agent's error code.
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import json
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from ..protocol.agent import ERR_INTERNAL, MAX_LINE_BYTES, OPS, AgentRequest, AgentResponse
from ..protocol.common import b64d
from ..protocol.devices import ScreenInfo
from ..protocol.receipts import Receipt, ReceiptKind
from .transport import PhoneError, SerialAttestation

log = logging.getLogger(__name__)

DEFAULT_TIMEOUT_S = 10.0
_READ_CHUNK = 64 * 1024
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_PATCH_LEVEL = re.compile(r"^(\d{4})-?(\d{2})(?:-?\d{2})?$")


class AgentClientError(Exception):
    """Base class for everything :class:`AgentClient` raises.

    Transport failures (timeouts, lost connections, protocol violations) are also
    :class:`~spare.phones.transport.PhoneError`; an agent's own error answer (:class:`AgentError`) is not."""


class AgentError(AgentClientError):
    """The agent answered ``ok: false``. ``code`` is one of the ``ERR_*`` strings of the protocol."""

    def __init__(self, op: str, code: str) -> None:
        super().__init__(f"agent op {op!r} failed: {code}")
        self.op = op
        self.code = code


class AgentTimeoutError(AgentClientError, TimeoutError, PhoneError):
    """No response arrived before the request's deadline."""


class AgentConnectionError(AgentClientError, ConnectionError, PhoneError):
    """The connection is closed or was lost before the response arrived."""


class AgentProtocolError(AgentClientError, PhoneError):
    """The agent sent something that violates the protocol (bad framing, JSON or result shape)."""


@dataclass(frozen=True)
class AgentHello:
    """Result of ``hello``: what the phone says about itself (the attestation chain is the proof)."""

    agent_version: str
    sdk_int: int
    manufacturer: str
    brand: str
    model: str
    device: str
    product: str
    android_release: str
    os_patch_level: int  # YYYYMM
    device_owner: bool
    id_attestation: bool
    strongbox: bool
    boot_id: str
    screen: ScreenInfo
    headless_system_user: bool  # UserManager.isHeadlessSystemUserMode(): hosts refuse such phones
    multi_user: bool  # UserManager.supportsMultipleUsers(): leases need a throwaway user


@dataclass(frozen=True)
class AgentIdentity:
    """Result of ``enroll`` and ``identity``: the K_id chain (DER, leaf first) and the phone's device_pub."""

    identity_chain: list[bytes]
    device_pub: str


@dataclass(frozen=True)
class SessionStarted:
    """Result of ``session_start``: the throwaway user's id and the phone-signed START receipt."""

    user_id: int
    receipt: Receipt


@dataclass(frozen=True)
class AgentStatus:
    """Result of ``status``."""

    battery_pct: int | None
    charging: bool | None
    thermal_status: int | None
    temp_c: float | None
    current_user: int
    users: list[int]
    boot_id: str
    open_lease_id: str | None


class AgentClient:
    """Pipelined JSON-lines client for one agent connection.

    Call :meth:`start` (or use ``async with``) before the first request. The client never reconnects: once
    the connection is lost every pending and future request raises :class:`AgentConnectionError`, and the
    owner opens a new client.
    """

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        default_timeout_s: float = DEFAULT_TIMEOUT_S,
        max_line_bytes: int = MAX_LINE_BYTES,
        name: str = "agent",
    ) -> None:
        if default_timeout_s <= 0:
            raise ValueError("default_timeout_s must be > 0")
        if max_line_bytes < 1024:
            raise ValueError("max_line_bytes must be >= 1024")
        self._reader = reader
        self._writer = writer
        self._default_timeout_s = default_timeout_s
        self._max_line_bytes = max_line_bytes
        self._name = name
        self._ids = itertools.count(1)
        self._pending: dict[int, asyncio.Future[AgentResponse]] = {}
        self._write_lock = asyncio.Lock()
        self._reader_task: asyncio.Task[None] | None = None
        self._failure: AgentClientError | None = None

    # ------------------------------------------------------------------ lifecycle

    async def __aenter__(self) -> AgentClient:
        self.start()
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.close()

    def start(self) -> None:
        """Start the background reader. Idempotent."""
        if self._reader_task is None and self._failure is None:
            self._reader_task = asyncio.create_task(self._read_loop(), name=f"{self._name}-reader")

    @property
    def closed(self) -> bool:
        """True once the connection is closed or failed; no request can succeed afterwards."""
        return self._failure is not None

    @property
    def pending_count(self) -> int:
        """Number of requests waiting for a response."""
        return len(self._pending)

    async def close(self) -> None:
        """Close the connection and fail every pending request. Idempotent."""
        self._fail(AgentConnectionError(f"{self._name}: connection closed"))
        task, self._reader_task = self._reader_task, None
        if task is not None and task is not asyncio.current_task():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        self._writer.close()
        with contextlib.suppress(ConnectionError, OSError):
            await self._writer.wait_closed()

    # ------------------------------------------------------------------ generic request

    async def request(self, op: str, args: Mapping[str, Any] | None = None, *, timeout_s: float | None = None
                      ) -> dict[str, Any]:
        """Send one request and return its ``result`` object.

        Raises :class:`AgentError` for an error response, :class:`AgentTimeoutError` when no response arrives
        within ``timeout_s`` (default: the client's), :class:`AgentConnectionError` when the connection is gone
        and :class:`AgentProtocolError` for malformed traffic.
        """
        if op not in OPS:
            raise ValueError(f"unknown agent op {op!r}")
        if self._reader_task is None and self._failure is None:
            raise RuntimeError("AgentClient.start() was not called")
        if self._failure is not None:
            raise self._failure
        req_id = next(self._ids)
        line = _encode_request(AgentRequest(id=req_id, op=op, args=dict(args or {})))
        if len(line) > self._max_line_bytes:
            raise AgentProtocolError(f"{op} request is {len(line)} bytes, above the line limit")
        future: asyncio.Future[AgentResponse] = asyncio.get_running_loop().create_future()
        self._pending[req_id] = future
        try:
            await self._send(line)
            response = await asyncio.wait_for(future, timeout_s if timeout_s is not None else self._default_timeout_s)
        except TimeoutError as exc:
            raise AgentTimeoutError(f"{self._name}: {op} (id {req_id}) timed out") from exc
        finally:
            self._pending.pop(req_id, None)
            if future.done() and not future.cancelled():
                future.exception()  # mark a failure as retrieved even when _send raised first
        if not response.ok:
            raise AgentError(op, response.error or ERR_INTERNAL)
        return response.result

    async def _send(self, line: bytes) -> None:
        async with self._write_lock:
            if self._failure is not None:
                raise self._failure
            try:
                self._writer.write(line)
                await self._writer.drain()
            except (ConnectionError, OSError) as exc:
                failure = AgentConnectionError(f"{self._name}: write failed: {exc}")
                self._fail(failure)
                raise failure from exc

    # ------------------------------------------------------------------ reader

    async def _read_loop(self) -> None:
        buffer = bytearray()
        try:
            while True:
                chunk = await self._reader.read(_READ_CHUNK)
                if not chunk:
                    self._fail(AgentConnectionError(f"{self._name}: connection closed by the agent"))
                    return
                buffer.extend(chunk)
                while (newline := buffer.find(b"\n")) >= 0:
                    line = bytes(buffer[:newline])
                    del buffer[: newline + 1]
                    if len(line) > self._max_line_bytes:
                        raise AgentProtocolError(f"{self._name}: response line above {self._max_line_bytes} bytes")
                    if line.strip():
                        self._dispatch(_decode_response(line))
                if len(buffer) > self._max_line_bytes:
                    raise AgentProtocolError(f"{self._name}: response line above {self._max_line_bytes} bytes")
        except AgentProtocolError as exc:
            log.warning("agent protocol violation, closing", extra={"event": "agent_protocol_error"})
            self._fail(exc)
            self._writer.close()
        except (ConnectionError, OSError) as exc:
            self._fail(AgentConnectionError(f"{self._name}: read failed: {exc}"))

    def _dispatch(self, response: AgentResponse) -> None:
        future = self._pending.get(response.id)
        if future is None:
            log.debug("dropping response for unknown or expired request id %d", response.id)
            return
        if not future.done():
            future.set_result(response)

    def _fail(self, error: AgentClientError) -> None:
        if self._failure is None:
            self._failure = error
        for future in self._pending.values():
            if not future.done():
                future.set_exception(self._failure)

    # ------------------------------------------------------------------ typed ops

    async def hello(self, *, timeout_s: float | None = None) -> AgentHello:
        """Device facts reported by the agent."""
        r = await self.request("hello", timeout_s=timeout_s)
        screen = _obj(r, "screen")
        try:
            screen_info = ScreenInfo(width=_int(screen, "width"), height=_int(screen, "height"),
                                     density_dpi=_int(screen, "density_dpi"))
        except ValidationError as exc:
            raise AgentProtocolError(f"hello: bad screen: {exc.errors()[0]['msg']}") from exc
        return AgentHello(
            agent_version=_str(r, "agent_version"),
            sdk_int=_int(r, "sdk_int"),
            manufacturer=_str(r, "manufacturer"),
            brand=_str(r, "brand"),
            model=_str(r, "model"),
            device=_str(r, "device"),
            product=_str(r, "product"),
            android_release=_str(r, "android_release"),
            os_patch_level=parse_patch_level(r.get("os_patch_level")),
            device_owner=_bool(r, "device_owner"),
            id_attestation=_bool(r, "id_attestation"),
            strongbox=_bool(r, "strongbox"),
            boot_id=_nonempty_str(r, "boot_id"),
            screen=screen_info,
            headless_system_user=_bool(r, "headless_system_user"),
            multi_user=_bool(r, "multi_user"),
        )

    async def enroll(self, miner_hotkey: str, *, force: bool = False, timeout_s: float | None = None) -> AgentIdentity:
        """Create K_id for ``miner_hotkey``. Raises ``AgentError('already_enrolled')`` unless ``force``."""
        r = await self.request("enroll", {"miner_hotkey": miner_hotkey, "force": force}, timeout_s=timeout_s)
        return _identity(r)

    async def identity(self, *, timeout_s: float | None = None) -> AgentIdentity:
        """The existing K_id chain. Raises ``AgentError('not_enrolled')`` before enrollment."""
        return _identity(await self.request("identity", timeout_s=timeout_s))

    async def serial_attest(self, anchor_block_hash_hex: str, miner_hotkey: str, *, timeout_s: float | None = None
                            ) -> SerialAttestation:
        """Phone-built bundle proof: the K_ser chain and K_id's signature over the bundle preimage."""
        r = await self.request(
            "serial_attest", {"anchor_block_hash_hex": anchor_block_hash_hex, "miner_hotkey": miner_hotkey},
            timeout_s=timeout_s,
        )
        return SerialAttestation(serial_chain=_chain(r, "serial_chain_b64"), identity_sig=_b64(r, "identity_sig_b64"))

    async def sign_nonce(self, nonce_hex: str, validator_hotkey: str, *, timeout_s: float | None = None) -> bytes:
        """K_id signature over the nonce preimage built by the phone."""
        r = await self.request("sign_nonce", {"nonce_hex": nonce_hex, "validator_hotkey": validator_hotkey},
                               timeout_s=timeout_s)
        return _b64(r, "sig_b64")

    async def session_start(self, lease_id: str, gateway_nonce: str, miner_hotkey: str, *,
                            timeout_s: float | None = None) -> SessionStarted:
        """Create and switch to a throwaway user; returns its id and the START receipt."""
        r = await self.request(
            "session_start", {"lease_id": lease_id, "gateway_nonce": gateway_nonce, "miner_hotkey": miner_hotkey},
            timeout_s=timeout_s,
        )
        receipt = _receipt(r, lease_id, ReceiptKind.START)
        if receipt.body.seq != 0:
            raise AgentProtocolError(f"session_start: START receipt has seq {receipt.body.seq}, expected 0")
        user_id = _int(r, "user_id")
        if user_id <= 0:
            raise AgentProtocolError(f"session_start: user_id {user_id} is not a secondary user")
        return SessionStarted(user_id=user_id, receipt=receipt)

    async def session_tick(self, lease_id: str, seq: int, *, timeout_s: float | None = None) -> Receipt:
        """The TICK receipt numbered ``seq`` of the open session: issued now if ``seq`` is the next number, the last
        one again if it was just issued (a retry after a lost answer). ``AgentError('bad_args')`` otherwise."""
        r = await self.request("session_tick", {"lease_id": lease_id, "seq": seq}, timeout_s=timeout_s)
        receipt = _receipt(r, lease_id, ReceiptKind.TICK)
        if receipt.body.seq != seq:
            raise AgentProtocolError(f"session_tick: receipt has seq {receipt.body.seq}, expected {seq}")
        return receipt

    async def session_end(self, lease_id: str, *, timeout_s: float | None = None) -> Receipt:
        """END receipt; the phone switches back to user 0 and removes the throwaway user.

        Raises ``AgentError('no_session')`` when no session is open."""
        r = await self.request("session_end", {"lease_id": lease_id}, timeout_s=timeout_s)
        return _receipt(r, lease_id, ReceiptKind.END)

    async def status(self, *, timeout_s: float | None = None) -> AgentStatus:
        """Battery, thermal state, users and boot id."""
        r = await self.request("status", timeout_s=timeout_s)
        users = r.get("users")
        if not isinstance(users, list) or not all(_is_int(u) for u in users):
            raise AgentProtocolError("status: users must be a list of integers")
        open_lease = r.get("open_lease_id")
        if open_lease is not None and not isinstance(open_lease, str):
            raise AgentProtocolError("status: open_lease_id must be a string or null")
        return AgentStatus(
            battery_pct=_opt_int(r, "battery_pct"),
            charging=_opt_bool(r, "charging"),
            thermal_status=_opt_int(r, "thermal_status"),
            temp_c=_opt_float(r, "temp_c"),
            current_user=_int(r, "current_user"),
            users=list(users),
            boot_id=_nonempty_str(r, "boot_id"),
            open_lease_id=open_lease,
        )

    async def policy_apply(self, *, timeout_s: float | None = None) -> list[str]:
        """Re-apply the device-owner policy set; returns the names of the applied policies."""
        r = await self.request("policy_apply", timeout_s=timeout_s)
        applied = r.get("applied")
        if not isinstance(applied, list) or not all(isinstance(a, str) for a in applied):
            raise AgentProtocolError("policy_apply: applied must be a list of strings")
        return list(applied)


# ---------------------------------------------------------------------- framing


def _encode_request(request: AgentRequest) -> bytes:
    return json.dumps(request.model_dump(mode="json"), separators=(",", ":"), ensure_ascii=False).encode() + b"\n"


def _decode_response(line: bytes) -> AgentResponse:
    try:
        return AgentResponse.model_validate_json(line)
    except ValidationError as exc:
        raise AgentProtocolError(f"malformed agent response: {exc.errors()[0]['msg']}") from exc


# ---------------------------------------------------------------------- result parsing


def parse_patch_level(value: object) -> int:
    """Normalise a security patch level (``202611``, ``"2026-11"``, ``"2026-11-05"``, ``20261105``) to YYYYMM."""
    if _is_int(value):
        digits = str(value)
    elif isinstance(value, str):
        digits = value.strip()
    else:
        raise AgentProtocolError(f"os_patch_level has unsupported type {type(value).__name__}")
    match = _PATCH_LEVEL.match(digits)
    if match is None:
        raise AgentProtocolError(f"os_patch_level {value!r} is not YYYY-MM[-DD]")
    year, month = int(match.group(1)), int(match.group(2))
    if not 1 <= month <= 12:
        raise AgentProtocolError(f"os_patch_level {value!r} has month {month}")
    return year * 100 + month


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _field(r: Mapping[str, Any], key: str) -> Any:
    if key not in r:
        raise AgentProtocolError(f"agent result is missing {key!r}")
    return r[key]


def _str(r: Mapping[str, Any], key: str) -> str:
    value = _field(r, key)
    if not isinstance(value, str):
        raise AgentProtocolError(f"{key!r} must be a string")
    return value


def _nonempty_str(r: Mapping[str, Any], key: str) -> str:
    value = _str(r, key)
    if not value:
        raise AgentProtocolError(f"{key!r} must not be empty")
    return value


def _int(r: Mapping[str, Any], key: str) -> int:
    value = _field(r, key)
    if not _is_int(value):
        raise AgentProtocolError(f"{key!r} must be an integer")
    return int(value)


def _bool(r: Mapping[str, Any], key: str) -> bool:
    value = _field(r, key)
    if not isinstance(value, bool):
        raise AgentProtocolError(f"{key!r} must be a boolean")
    return value


def _obj(r: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = _field(r, key)
    if not isinstance(value, dict):
        raise AgentProtocolError(f"{key!r} must be an object")
    return value


def _opt_int(r: Mapping[str, Any], key: str) -> int | None:
    return None if r.get(key) is None else _int(r, key)


def _opt_bool(r: Mapping[str, Any], key: str) -> bool | None:
    return None if r.get(key) is None else _bool(r, key)


def _opt_float(r: Mapping[str, Any], key: str) -> float | None:
    value = r.get(key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AgentProtocolError(f"{key!r} must be a number")
    return float(value)


def _decode_b64(value: object, label: str) -> bytes:
    if not isinstance(value, str):
        raise AgentProtocolError(f"{label} must be a base64 string")
    try:
        data = b64d(value)
    except ValueError as exc:
        raise AgentProtocolError(f"{label} is not valid base64") from exc
    if not data:
        raise AgentProtocolError(f"{label} is empty")
    return data


def _b64(r: Mapping[str, Any], key: str) -> bytes:
    return _decode_b64(_field(r, key), repr(key))


def _chain(r: Mapping[str, Any], key: str) -> list[bytes]:
    value = _field(r, key)
    if not isinstance(value, list) or not 2 <= len(value) <= 8:
        raise AgentProtocolError(f"{key!r} must be a list of 2 to 8 certificates")
    return [_decode_b64(item, f"{key}[{i}]") for i, item in enumerate(value)]


def _identity(r: Mapping[str, Any]) -> AgentIdentity:
    device_pub = _str(r, "device_pub")
    if not _HEX64.match(device_pub):
        raise AgentProtocolError("device_pub must be 64 lower-case hex characters")
    return AgentIdentity(identity_chain=_chain(r, "identity_chain_b64"), device_pub=device_pub)


def _receipt(r: Mapping[str, Any], lease_id: str, kind: ReceiptKind) -> Receipt:
    try:
        receipt = Receipt.model_validate(_obj(r, "receipt"))
    except ValidationError as exc:
        raise AgentProtocolError(f"malformed receipt: {exc.errors()[0]['msg']}") from exc
    if receipt.body.lease_id != lease_id:
        raise AgentProtocolError(f"receipt is for lease {receipt.body.lease_id}, expected {lease_id}")
    if receipt.body.kind is not kind:
        raise AgentProtocolError(f"receipt kind is {receipt.body.kind.value}, expected {kind.value}")
    return receipt


# ---------------------------------------------------------------------- in-memory transport


class _PipeEnd(asyncio.Transport):
    """Write side of one direction of :func:`memory_pipe`: bytes go straight into the peer's reader."""

    def __init__(self, own_reader: asyncio.StreamReader, peer_reader: asyncio.StreamReader) -> None:
        super().__init__()
        self._own_reader = own_reader
        self._peer_reader = peer_reader
        self._protocol: asyncio.BaseProtocol | None = None
        self._closing = False
        self._eof_sent = False
        self.peer: _PipeEnd | None = None

    def set_protocol(self, protocol: asyncio.BaseProtocol) -> None:
        self._protocol = protocol

    def get_protocol(self) -> asyncio.BaseProtocol:
        if self._protocol is None:
            raise RuntimeError("memory pipe end has no protocol")
        return self._protocol

    def is_closing(self) -> bool:
        return self._closing

    def write(self, data: bytes | bytearray | memoryview) -> None:
        if self._closing or self._eof_sent:
            raise ConnectionResetError("memory pipe is closed for writing")
        if self.peer is not None and self.peer._closing:
            return  # the peer hung up; like a socket, writes vanish until the writer notices EOF
        self._peer_reader.feed_data(bytes(data))

    def can_write_eof(self) -> bool:
        return True

    def write_eof(self) -> None:
        if not self._eof_sent:
            self._eof_sent = True
            self._peer_reader.feed_eof()

    def close(self) -> None:
        if self._closing:
            return
        self._closing = True
        self.write_eof()
        self._own_reader.feed_eof()  # our own reader sees EOF too, as with a closed socket (idempotent)
        if self._protocol is not None:
            asyncio.get_running_loop().call_soon(self._protocol.connection_lost, None)

    def abort(self) -> None:
        self.close()

    def get_write_buffer_size(self) -> int:
        return 0


def memory_pipe() -> tuple[tuple[asyncio.StreamReader, asyncio.StreamWriter],
                           tuple[asyncio.StreamReader, asyncio.StreamWriter]]:
    """A connected pair of in-memory asyncio streams, ``(client_end, server_end)``.

    Bytes written on one end arrive at the other end's reader; closing either end delivers EOF to both
    readers. Used by the SimPhone (AgentClient <-> SimAgent) and by tests. Must be called inside a running
    event loop.
    """
    loop = asyncio.get_running_loop()
    reader_a, reader_b = asyncio.StreamReader(), asyncio.StreamReader()
    end_a, end_b = _PipeEnd(reader_a, reader_b), _PipeEnd(reader_b, reader_a)
    end_a.peer, end_b.peer = end_b, end_a

    def make_writer(end: _PipeEnd, reader: asyncio.StreamReader) -> asyncio.StreamWriter:
        protocol = asyncio.StreamReaderProtocol(reader)
        end.set_protocol(protocol)
        protocol.connection_made(end)
        return asyncio.StreamWriter(end, protocol, reader, loop)

    return (reader_a, make_writer(end_a, reader_a)), (reader_b, make_writer(end_b, reader_b))
