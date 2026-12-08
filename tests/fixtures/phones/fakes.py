"""Test doubles for the phone transport: a scripted adb runner and an in-process agent speaking JSON lines."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import datetime
import inspect
import json
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID

from spare.crypto import p256
from spare.phones.adbtool import AdbResult, AdbTimeoutError
from spare.protocol.attest import device_pub_from_spki, nonce_preimage
from spare.protocol.receipts import Receipt, ReceiptBody, ReceiptKind

ALICE = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
VALIDATOR = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
GATEWAY_NONCE = "cd" * 32
LEASE_ID = "ls_" + "0123456789abcdef01234567"
SERIAL = "R58N12ABCDE"

# The agent's K_id: a real P-256 key behind a self-signed leaf, so the host can check its proof of possession.
KID = p256.derive_private_key(b"spare-fake-agent-kid")


def _leaf_cert(key: Any) -> bytes:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fake K_id")])
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(start).not_valid_after(start + datetime.timedelta(days=3650))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(Encoding.DER)


CERT_A = _leaf_cert(KID)
CERT_B = b"\x30\x82cert-root"
KID_SPKI = KID.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
DEVICE_PUB = device_pub_from_spki(KID_SPKI)

# An app squatting the agent's socket name (DT-9) with a key of its own, which it can prove it holds.
SQUATTER = p256.derive_private_key(b"an app squatting the agent's socket")
SQUATTER_CERT = _leaf_cert(SQUATTER)
SQUATTER_PUB = device_pub_from_spki(SQUATTER.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))


def ok(stdout: bytes | str = b"", stderr: bytes | str = b"", returncode: int = 0) -> AdbResult:
    """An adb result with the given output."""
    out = stdout.encode() if isinstance(stdout, str) else stdout
    err = stderr.encode() if isinstance(stderr, str) else stderr
    return AdbResult(returncode=returncode, stdout=out, stderr=err)


def fail(stderr: str, returncode: int = 1, stdout: str = "") -> AdbResult:
    return ok(stdout=stdout, stderr=stderr, returncode=returncode)


Responder = AdbResult | Callable[[list[str]], AdbResult | Awaitable[AdbResult]]


@dataclass
class _Rule:
    match: Callable[[list[str]], bool]
    respond: Responder
    times: int | None


class FakeAdb:
    """Scripted :class:`~spare.phones.adbtool.CommandRunner`.

    Records every call as the argument list after ``adb -s <serial>``. Rules are checked newest first; a rule
    added with ``times`` is used that many times. Unmatched calls fail with exit code 1.
    """

    def __init__(self, serial: str = SERIAL, *, port: int = 40123) -> None:
        self.serial = serial
        self.calls: list[list[str]] = []
        self.timeouts: list[float] = []
        self._rules: list[_Rule] = []
        self.forward_port = port
        self.forwards: set[int] = set()
        self.on(lambda a: a == ["get-state"], ok("device\n"))
        self.on(lambda a: a[:2] == ["forward", "tcp:0"], self._forward)
        self.on(lambda a: a[:2] == ["forward", "--remove"], self._remove_forward)
        self.on_shell("getprop ro.product.cpu.abi", ok("arm64-v8a\n"))

    def _forward(self, args: list[str]) -> AdbResult:
        self.forwards.add(self.forward_port)
        return ok(f"{self.forward_port}\n")

    def _remove_forward(self, args: list[str]) -> AdbResult:
        port = int(args[2].removeprefix("tcp:"))
        if port not in self.forwards:
            return fail(f"adb: error: listener 'tcp:{port}' not found")
        self.forwards.discard(port)
        return ok()

    def on(self, match: Callable[[list[str]], bool], respond: Responder, *, times: int | None = None) -> None:
        self._rules.append(_Rule(match, respond, times))

    def on_shell(self, prefix: str, respond: Responder, *, times: int | None = None) -> None:
        """Match ``adb shell <command>`` whose command string starts with ``prefix``."""
        self.on(lambda a: len(a) == 2 and a[0] == "shell" and a[1].startswith(prefix), respond, times=times)

    def on_exec_out(self, prefix: str, respond: Responder, *, times: int | None = None) -> None:
        self.on(lambda a: len(a) == 2 and a[0] == "exec-out" and a[1].startswith(prefix), respond, times=times)

    def shell_calls(self, prefix: str = "") -> list[str]:
        return [a[1] for a in self.calls if a[0] == "shell" and a[1].startswith(prefix)]

    async def __call__(self, argv: Sequence[str], *, timeout_s: float) -> AdbResult:
        argv = list(argv)
        assert argv[1:3] == ["-s", self.serial], argv
        args = argv[3:]
        self.calls.append(args)
        self.timeouts.append(timeout_s)
        for rule in reversed(self._rules):
            if rule.times == 0 or not rule.match(args):
                continue
            if rule.times is not None:
                rule.times -= 1
            respond = rule.respond
            if isinstance(respond, AdbResult):
                return respond
            result = respond(args)
            if inspect.isawaitable(result):
                try:
                    result = await asyncio.wait_for(result, timeout_s)
                except TimeoutError as exc:
                    raise AdbTimeoutError("fake adb timed out") from exc
            return result
        return fail(f"unexpected adb call {args}")


def make_receipt(lease_id: str, kind: ReceiptKind, seq: int, served_ms: int = 0) -> dict[str, Any]:
    body = ReceiptBody(kind=kind, lease_id=lease_id, device_pub=DEVICE_PUB, miner_hotkey=ALICE, seq=seq,
                       t_ms=1_700_000_000_000 + seq, served_ms=served_ms, gateway_nonce=GATEWAY_NONCE)
    return Receipt(body=body, sig=base64.b64encode(b"sig-" + bytes([seq])).decode()).model_dump(mode="json")


class AgentFailure(Exception):
    """Raise inside a FakeAgent handler to answer ``ok: false`` with ``code``."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


Handler = Callable[[dict[str, Any]], dict[str, Any] | Awaitable[dict[str, Any]]]


@dataclass
class FakeAgent:
    """In-process agent: answers every request in its own task, so slow ops do not block quick ones."""

    boot_id: str = "boot-1"
    enrolled: bool = True
    user_id: int = 10
    open_lease: str | None = None
    seq: int = 0
    requests: list[dict[str, Any]] = field(default_factory=list)
    overrides: dict[str, Handler] = field(default_factory=dict)
    _tasks: set[asyncio.Task[None]] = field(default_factory=set)
    _servers: list[asyncio.Server] = field(default_factory=list)
    _writers: list[asyncio.StreamWriter] = field(default_factory=list)

    # ----------------------------------------------------------- default behaviour

    def handle_hello(self, args: dict[str, Any]) -> dict[str, Any]:
        return {
            "agent_version": "0.1.0", "sdk_int": 36, "manufacturer": "Google", "brand": "google",
            "model": "Pixel 8a", "device": "akita", "product": "akita", "android_release": "16",
            "os_patch_level": "2026-11-05", "device_owner": True, "id_attestation": True, "strongbox": True,
            "boot_id": self.boot_id, "screen": {"width": 1080, "height": 2400, "density_dpi": 420},
            "headless_system_user": False, "multi_user": True,
        }

    def _identity(self) -> dict[str, Any]:
        chain = [base64.b64encode(c).decode() for c in (CERT_A, CERT_B)]
        return {"identity_chain_b64": chain, "device_pub": DEVICE_PUB}

    def handle_identity(self, args: dict[str, Any]) -> dict[str, Any]:
        if not self.enrolled:
            raise AgentFailure("not_enrolled")
        return self._identity()

    def handle_enroll(self, args: dict[str, Any]) -> dict[str, Any]:
        if self.enrolled and not args.get("force", False):
            raise AgentFailure("already_enrolled")
        self.enrolled = True
        return self._identity()

    def handle_serial_attest(self, args: dict[str, Any]) -> dict[str, Any]:
        chain = [base64.b64encode(c).decode() for c in (b"serial-leaf", CERT_B)]
        return {"serial_chain_b64": chain, "identity_sig_b64": base64.b64encode(b"bundle-sig").decode()}

    def handle_sign_nonce(self, args: dict[str, Any]) -> dict[str, Any]:
        signature = p256.sign(KID, nonce_preimage(args["nonce_hex"], args["validator_hotkey"], DEVICE_PUB))
        return {"sig_b64": base64.b64encode(signature).decode()}

    def handle_session_start(self, args: dict[str, Any]) -> dict[str, Any]:
        if self.open_lease is not None:
            raise AgentFailure("session_open")
        self.open_lease, self.seq = args["lease_id"], 0
        return {"user_id": self.user_id, "receipt": make_receipt(args["lease_id"], ReceiptKind.START, 0)}

    def handle_session_tick(self, args: dict[str, Any]) -> dict[str, Any]:
        if self.open_lease != args["lease_id"]:
            raise AgentFailure("no_session")
        if args["seq"] == self.seq + 1:
            self.seq += 1
        elif args["seq"] != self.seq or self.seq == 0:  # only the next tick, or the last one again
            raise AgentFailure("bad_args")
        return {"receipt": make_receipt(args["lease_id"], ReceiptKind.TICK, args["seq"], served_ms=args["seq"] * 500)}

    def handle_session_end(self, args: dict[str, Any]) -> dict[str, Any]:
        if self.open_lease != args["lease_id"]:
            raise AgentFailure("no_session")
        self.open_lease = None
        self.seq += 1
        return {"receipt": make_receipt(args["lease_id"], ReceiptKind.END, self.seq, served_ms=self.seq * 500)}

    def handle_status(self, args: dict[str, Any]) -> dict[str, Any]:
        current = self.user_id if self.open_lease else 0
        users = [0, self.user_id] if self.open_lease else [0]
        return {"battery_pct": 80, "charging": True, "thermal_status": 0, "temp_c": 31.5,
                "current_user": current, "users": users, "boot_id": self.boot_id, "open_lease_id": self.open_lease}

    def handle_policy_apply(self, args: dict[str, Any]) -> dict[str, Any]:
        return {"applied": ["no_factory_reset", "no_safe_boot"]}

    def squat(self) -> None:
        """From now on answer as an app squatting the agent's socket name: with the squatter's identity, which it
        proves (``overrides.clear()`` brings the real agent back)."""
        self.overrides["identity"] = lambda args: {
            "identity_chain_b64": [base64.b64encode(c).decode() for c in (SQUATTER_CERT, CERT_B)],
            "device_pub": SQUATTER_PUB}
        self.overrides["sign_nonce"] = lambda args: {"sig_b64": base64.b64encode(p256.sign(
            SQUATTER, nonce_preimage(args["nonce_hex"], args["validator_hotkey"], SQUATTER_PUB))).decode()}

    # ----------------------------------------------------------- serving

    async def _answer(self, request: dict[str, Any], writer: asyncio.StreamWriter) -> None:
        op = request["op"]
        handler = self.overrides.get(op) or getattr(self, f"handle_{op}", None)
        response: dict[str, Any]
        try:
            if handler is None:
                raise AgentFailure("unsupported")
            result = handler(request.get("args", {}))
            if inspect.isawaitable(result):
                result = await result
            response = {"id": request["id"], "ok": True, "result": result, "error": None}
        except AgentFailure as exc:
            response = {"id": request["id"], "ok": False, "result": {}, "error": exc.code}
        if writer.is_closing():
            return
        writer.write(json.dumps(response).encode() + b"\n")
        with contextlib.suppress(ConnectionError):
            await writer.drain()

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Answer requests until EOF."""
        self._writers.append(writer)
        try:
            while line := await reader.readline():
                request = json.loads(line)
                self.requests.append(request)
                task = asyncio.create_task(self._answer(request, writer))
                self._tasks.add(task)
                task.add_done_callback(self._tasks.discard)
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    async def listen(self) -> int:
        """Serve on 127.0.0.1 and return the port (what ``adb forward`` would expose)."""
        server = await asyncio.start_server(self.serve, "127.0.0.1", 0)
        self._servers.append(server)
        return int(server.sockets[0].getsockname()[1])

    async def drop_connections(self) -> None:
        """Simulate the phone vanishing (reboot): close every open connection."""
        for writer in self._writers:
            writer.close()
        self._writers.clear()
        await asyncio.sleep(0.01)

    async def stop(self) -> None:
        for task in list(self._tasks):
            task.cancel()
        await self.drop_connections()
        for server in self._servers:
            server.close()
            await server.wait_closed()

    def ops(self) -> list[str]:
        return [r["op"] for r in self.requests]
