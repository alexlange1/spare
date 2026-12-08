"""Test doubles for the miner host: a fake gateway hub, fake validator probe servers, chain bootstrap, hosts.

The fake servers speak ``spare.protocol.hub`` over real WebSockets (``websockets`` on a random loopback port) and
check btauth on the upgrade exactly as the gateway and validators must. They are deliberately small and do not
import ``spare.gateway`` or ``spare.validator``.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http import HTTPStatus
from pathlib import Path
from typing import Any

from bittensor import http_auth
from pydantic import TypeAdapter
from websockets.asyncio.server import Request, Response, Server, ServerConnection, serve
from websockets.exceptions import ConnectionClosed

from spare.attestation.bundle import AnchorBlock, VerifierConfig
from spare.attestation.roots import TrustAnchors
from spare.attestation.simca import SimCA
from spare.chain.fake import FakeChain, wall_clock_ms
from spare.chain.keys import KeyBundle, dev_bundle
from spare.config import PROFILES, Network, Profile, Settings, SimPhoneSpec, Timing
from spare.crypto import sr25519
from spare.miner.host import HostOptions, MinerHost
from spare.miner.metrics import MinerMetrics
from spare.net import btauth
from spare.phones.sim import SimPhone, build_sim_phones
from spare.phones.transport import PhoneCapabilities, PhoneError, PhoneHealth, PhoneTransport, SerialAttestation
from spare.protocol.common import RAO_PER_TAO, new_lease_id, new_nonce_hex
from spare.protocol.devices import DeviceSpec, HostInfo
from spare.protocol.hub import (
    HUB_PATH,
    PROBE_PATH,
    Ack,
    BundlePush,
    Hello,
    HostMessage,
    LeaseStart,
    ProbeWelcome,
    ReceiptPush,
    Welcome,
    decode_frame,
    probe_welcome_preimage,
)
from spare.protocol.leases import Action, ActionResult
from spare.protocol.receipts import Receipt

SETTINGS = Settings(network=Network.MOCK)
SIM_CA = SimCA.from_seed(b"spare-miner-tests")
MINER = dev_bundle("//Spare/Miner/1", "//Spare/Miner/1", SETTINGS)
MINER2 = dev_bundle("//Spare/Miner/2", "//Spare/Miner/2", SETTINGS)
GATEWAY = dev_bundle("//Spare/Owner", "//Spare/Owner", SETTINGS)
VALIDATOR_A = dev_bundle("//Spare/Validator/1", "//Spare/Validator/1", SETTINGS)
VALIDATOR_B = dev_bundle("//Spare/Validator/2", "//Spare/Validator/2", SETTINGS)
STRANGER = dev_bundle("//Spare/Stranger", "//Spare/Stranger", SETTINGS)
HOST_INFO = HostInfo(country="DE", network="wifi")
TAO = RAO_PER_TAO
_HOST_MESSAGE: TypeAdapter[HostMessage] = TypeAdapter(HostMessage)


def timing(**overrides: float) -> Timing:
    """The test profile, sped up: 1 s attestation periods on 0.05 s blocks, 0.2 s receipts."""
    base = PROFILES[Profile.TEST].model_dump()
    base.update({"attest_period_blocks": 20, "receipt_interval_s": 0.2, "lease_reconnect_grace_s": 1.0})
    base.update(overrides)
    return Timing(**base)


# ---------------------------------------------------------------------------------------------- chain


async def bootstrap_chain(*, validators: Sequence[KeyBundle] = (VALIDATOR_A, VALIDATOR_B),
                          miners: Sequence[KeyBundle] = (MINER,), block_time_s: float = 0.05) -> tuple[FakeChain, int]:
    """A fake chain with a started subnet, staked validators (with permits) and registered miners; auto-mining."""
    chain = FakeChain(block_time_s=block_time_s, auto_mine=True, clock=wall_clock_ms)
    for key in (GATEWAY, *validators, *miners):
        await chain.fund(key.coldkey_ss58, 5_000 * TAO)
    netuid = await chain.ensure_subnet(GATEWAY)
    await chain.sudo_set(netuid, "serving_rate_limit", 0)
    await chain.sudo_set(netuid, "tempo", 5)
    for key in (*validators, *miners):
        await chain.register(netuid, key)
    for key in validators:
        await chain.add_stake(netuid, key, 100 * TAO)
    await chain.mine(7)  # one epoch: validator permits
    await chain.connect()
    return chain, netuid


async def anchor_block(chain: FakeChain, number: int) -> AnchorBlock:
    ts = await chain.block_timestamp_ms(number)
    return AnchorBlock(number=number, block_hash=await chain.block_hash(number),
                       timestamp=datetime.fromtimestamp(ts / 1000, tz=UTC))


async def sim_verifier(chain: FakeChain, *, apb: int = 20) -> VerifierConfig:
    settings = Settings(network=Network.MOCK, trust_anchors="sim", status_list="none",
                        sim_root_spki_sha256=SIM_CA.root_spki_sha256, timing_overrides={"attest_period_blocks": apb},
                        profile=Profile.TEST)
    return VerifierConfig.from_settings(settings, TrustAnchors.from_settings(settings, await chain.genesis_hash()))


# ---------------------------------------------------------------------------------------------- phones


def sim_phones(state_dir: Path | None, count: int = 2, **spec: Any) -> list[SimPhone]:
    specs = [SimPhoneSpec(index=i, seed=7, action_latency_ms=spec.pop("action_latency_ms", 5), **spec)
             for i in range(count)]
    return build_sim_phones(specs, state_dir, ca=SIM_CA)


# ---------------------------------------------------------------------------------------------- servers


def _verify(request: Request, receiver: KeyBundle, store: btauth.InMemoryNonceStore) -> str | None:
    try:
        return btauth.verify_headers(request.headers, b"", method="GET", path=request.path,
                                     self_hotkey_ss58=receiver.hotkey_ss58, nonce_store=store)
    except btauth.BtAuthError:
        return None


@dataclass
class Received:
    """Everything one fake server received, per connection."""

    hellos: list[Hello] = field(default_factory=list)
    messages: list[Any] = field(default_factory=list)  # (conn_no, model)
    frames: list[tuple[str, int, bytes]] = field(default_factory=list)
    callers: list[str] = field(default_factory=list)


class FakeServer:
    """Base: a WebSocket server on 127.0.0.1:<random> with btauth on the upgrade."""

    path = "/"

    def __init__(self, identity: KeyBundle) -> None:
        self.identity = identity
        self.hotkey = identity.hotkey_ss58
        self.received = Received()
        self.rejected = 0
        self.conn_no = 0
        self._server: Server | None = None
        self._conn: ServerConnection | None = None
        self._nonces = btauth.InMemoryNonceStore()
        self._new_message = asyncio.Condition()
        self.accept = True

    async def start(self) -> None:
        self._server = await serve(self._handler, "127.0.0.1", 0, process_request=self._process_request,
                                   max_size=32 * 1024 * 1024)

    @property
    def port(self) -> int:
        assert self._server is not None
        return int(next(iter(self._server.sockets)).getsockname()[1])

    @property
    def http_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._server.wait_closed(), 3)

    def _process_request(self, connection: ServerConnection, request: Request) -> Response | None:
        if request.path.split("?")[0] != self.path:
            return connection.respond(HTTPStatus.NOT_FOUND, "no such path\n")
        caller = _verify(request, self.identity, self._nonces)
        if caller is None or not self.accept:
            self.rejected += 1
            return connection.respond(HTTPStatus.FORBIDDEN, "btauth failed\n")
        self.received.callers.append(caller)
        return None

    async def _handler(self, ws: ServerConnection) -> None:
        self.conn_no += 1
        conn = self.conn_no
        self._conn = ws
        try:
            self.received.hellos.append(await self.handshake(ws))
            await self._notify()
            async for raw in ws:
                if isinstance(raw, bytes):
                    self.received.frames.append(decode_frame(raw))
                else:
                    message = _HOST_MESSAGE.validate_json(raw)
                    self.received.messages.append((conn, message))
                    await self.on_message(ws, message)
                await self._notify()
        except ConnectionClosed:
            pass
        finally:
            if self._conn is ws:
                self._conn = None

    async def handshake(self, ws: ServerConnection) -> Hello:
        """The opening exchange; returns the host's ``Hello``."""
        raise NotImplementedError

    async def on_message(self, ws: ServerConnection, message: Any) -> None:
        """Called for every message after the handshake."""

    @staticmethod
    async def recv_hello(ws: ServerConnection) -> Hello:
        hello = _HOST_MESSAGE.validate_json(await ws.recv())
        assert isinstance(hello, Hello), hello
        return hello

    async def _notify(self) -> None:
        async with self._new_message:
            self._new_message.notify_all()

    async def send(self, model: Any) -> None:
        for _ in range(100):
            if self._conn is not None:
                break
            await asyncio.sleep(0.02)
        assert self._conn is not None, "no host connected"
        await self._conn.send(model.model_dump_json())

    async def drop(self) -> None:
        """Close the current host connection (abnormally, as a network failure would)."""
        conn = self._conn
        if conn is not None:
            conn.transport.abort()  # type: ignore[union-attr]

    @property
    def connected(self) -> bool:
        return self._conn is not None

    def of_type(self, cls: type, pred: Callable[[Any], bool] = lambda m: True) -> list[Any]:
        return [m for _, m in self.received.messages if isinstance(m, cls) and pred(m)]

    async def wait_for(self, cls: type, pred: Callable[[Any], bool] = lambda m: True, *, count: int = 1,
                       within: float = 10.0) -> list[Any]:
        async with asyncio.timeout(within), self._new_message:
            await self._new_message.wait_for(lambda: len(self.of_type(cls, pred)) >= count)
        return self.of_type(cls, pred)

    async def wait_hellos(self, count: int, within: float = 10.0) -> Hello:
        async with asyncio.timeout(within), self._new_message:
            await self._new_message.wait_for(lambda: len(self.received.hellos) >= count)
        return self.received.hellos[-1]

    async def wait_frames(self, count: int, within: float = 10.0) -> None:
        async with asyncio.timeout(within), self._new_message:
            await self._new_message.wait_for(lambda: len(self.received.frames) >= count)


class FakeGateway(FakeServer):
    """A gateway hub: answers Hello with Welcome (open leases = Hello's leases it still knows) and acknowledges the
    host's outbox messages (unless ``ack_outbox`` is False)."""

    path = HUB_PATH

    def __init__(self, identity: KeyBundle = GATEWAY, *, timing_: Timing | None = None, netuid: int = 2) -> None:
        super().__init__(identity)
        self.timing = timing_ or timing()
        self.netuid = netuid
        self.leases: set[str] = set()
        self.welcome_hotkey: str | None = None  # override to test a wrong hotkey
        self.ack_outbox = True

    @property
    def url(self) -> str:
        return self.http_url

    async def handshake(self, ws: ServerConnection) -> Hello:
        hello = await self.recv_hello(ws)
        await ws.send(self.welcome(hello).model_dump_json())
        return hello

    async def on_message(self, ws: ServerConnection, message: Any) -> None:
        outbox_id = getattr(message, "outbox_id", None)
        if outbox_id is not None and self.ack_outbox:
            await ws.send(Ack(outbox_ids=[outbox_id]).model_dump_json())

    def welcome(self, hello: Hello) -> Welcome:
        known = [lease.lease_id for lease in hello.open_leases if lease.lease_id in self.leases]
        return Welcome(gateway_hotkey=self.welcome_hotkey or self.hotkey, netuid=self.netuid,
                       server_time_ms=wall_clock_ms(), receipt_interval_ms=int(self.timing.receipt_interval_s * 1000),
                       attest_period_blocks=self.timing.attest_period_blocks,
                       ledger_period_ms=self.timing.ledger_period_ms,
                       lease_reconnect_grace_ms=int(self.timing.lease_reconnect_grace_s * 1000), open_leases=known)

    async def start_lease(self, device_pub: str, *, minutes: float = 10.0, lease_id: str | None = None) -> LeaseStart:
        msg = LeaseStart(lease_id=lease_id or new_lease_id(), device_pub=device_pub, gateway_nonce=new_nonce_hex(),
                         expires_ms=wall_clock_ms() + int(minutes * 60_000))
        self.leases.add(msg.lease_id)
        await self.send(msg)
        return msg

    def receipts(self, lease_id: str) -> list[ReceiptPush]:
        return self.of_type(ReceiptPush, lambda m: m.lease_id == lease_id)

    def bundles(self) -> list[BundlePush]:
        return self.of_type(BundlePush)


class FakeValidator(FakeServer):
    """A validator probe server: greets with a ProbeWelcome signed for the connection, then reads Hello."""

    path = PROBE_PATH

    def __init__(self, identity: KeyBundle, *, netuid: int = 2) -> None:
        super().__init__(identity)
        self.netuid = netuid
        self.welcome_hotkey: str | None = None  # override to test a wrong hotkey
        self.welcome_signer: KeyBundle | None = None  # override to test a welcome another key signed

    async def handshake(self, ws: ServerConnection) -> Hello:
        assert ws.request is not None
        headers = ws.request.headers
        now = wall_clock_ms()
        preimage = probe_welcome_preimage(headers[http_auth.HEADER_HOTKEY], headers[btauth.NONCE_HEADER], now)
        signer = self.welcome_signer or self.identity
        await ws.send(ProbeWelcome(validator_hotkey=self.welcome_hotkey or self.hotkey, netuid=self.netuid,
                                   server_time_ms=now, signature=sr25519.sign(signer.hotkey, preimage))
                      .model_dump_json())
        return await self.recv_hello(ws)


# ---------------------------------------------------------------------------------------------- hosts


async def until(cond: Callable[[], bool], within: float = 10.0) -> None:
    """Poll ``cond`` until it holds (test helper)."""
    async with asyncio.timeout(within):
        while not cond():  # noqa: ASYNC110 - polling state owned by the code under test
            await asyncio.sleep(0.02)


async def outbox_empty(host: MinerHost, within: float = 10.0) -> None:
    """Wait until the host has handed every buffered message and lease over to the gateway."""
    async with asyncio.timeout(within):
        while await host.store.outbox_size() or await host.store.leases():  # noqa: ASYNC110
            await asyncio.sleep(0.05)


def host_options(state_dir: Path, netuid: int, gateway_url: str, **overrides: Any) -> HostOptions:
    values: dict[str, Any] = {
        "signer": MINER, "network": Network.MOCK, "netuid": netuid, "timing": timing(), "gateway_url": gateway_url,
        "host": HOST_INFO,
        "state_dir": state_dir, "gateway_hotkey": GATEWAY.hotkey_ss58, "discover_validators": False,
        "backoff_base_s": 0.05, "backoff_cap_s": 0.3, "health_interval_s": 0.1, "probe_refresh_s": 0.5,
    }
    values.update(overrides)
    return HostOptions(**values)


def make_host(state_dir: Path, chain: FakeChain, netuid: int, gateway_url: str,
              transports: Sequence[PhoneTransport], **overrides: Any) -> MinerHost:
    return MinerHost(host_options(state_dir, netuid, gateway_url, **overrides), chain, transports,
                     metrics=MinerMetrics())


class FlakyPhone:
    """Wraps a SimPhone; while ``down`` every call fails as an unplugged phone would. ``caps_extra`` is merged into
    the capabilities (e.g. the agent hello's ``headless_system_user`` flag)."""

    def __init__(self, inner: SimPhone, *, down: bool = False, caps_extra: dict[str, str] | None = None) -> None:
        self.inner = inner
        self.down = down
        self.caps_extra = caps_extra or {}
        self.opens = 0

    @property
    def transport_id(self) -> str:
        return self.inner.transport_id

    def _check(self) -> None:
        if self.down:
            raise PhoneError("phone unplugged")

    async def open(self) -> None:
        self.opens += 1
        self._check()
        await self.inner.open()

    async def close(self) -> None:
        await self.inner.close()

    async def spec(self) -> DeviceSpec:
        self._check()
        return await self.inner.spec()

    async def capabilities(self) -> PhoneCapabilities:
        self._check()
        caps = await self.inner.capabilities()
        return dataclasses.replace(caps, extra={**caps.extra, **self.caps_extra})

    async def health(self) -> PhoneHealth:
        if self.down:
            return PhoneHealth(online=False, detail="unplugged")
        return await self.inner.health()

    async def identity_chain(self, miner_hotkey: str) -> list[bytes]:
        self._check()
        return await self.inner.identity_chain(miner_hotkey)

    async def serial_attestation(self, anchor_block_hash_hex: str, miner_hotkey: str) -> SerialAttestation:
        self._check()
        return await self.inner.serial_attestation(anchor_block_hash_hex, miner_hotkey)

    async def sign_nonce(self, nonce_hex: str, validator_hotkey: str) -> bytes:
        self._check()
        return await self.inner.sign_nonce(nonce_hex, validator_hotkey)

    async def start_session(self, lease_id: str, gateway_nonce: str, miner_hotkey: str) -> Receipt:
        self._check()
        return await self.inner.start_session(lease_id, gateway_nonce, miner_hotkey)

    async def tick(self, lease_id: str, seq: int) -> Receipt:
        self._check()
        return await self.inner.tick(lease_id, seq)

    async def end_session(self, lease_id: str) -> Receipt | None:
        self._check()
        return await self.inner.end_session(lease_id)

    async def resume_session(self, lease_id: str) -> bool:
        self._check()
        return await self.inner.resume_session(lease_id)

    async def perform(self, action: Action, timeout_s: float | None = None) -> ActionResult:
        return await self.inner.perform(action, timeout_s)

    async def frame(self, max_size: int = 720, quality: int = 60) -> bytes:
        self._check()
        return await self.inner.frame(max_size, quality)
