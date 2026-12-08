"""Builders for the validator tests: a synthetic clock, a bootstrapped fake chain, simulated miners with probe-link
clients, the stub gateway and a validator service wired to all of them. The simulated phones' browsers load check
pages from the validator service under test, in process."""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import websockets
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI

from spare.attestation.simca import ChainOptions, SimCA, SimDevice
from spare.chain.fake import FakeChain
from spare.chain.keys import KeyBundle, dev_bundle, keypair_from_dev_uri
from spare.config import Network, Profile, Settings, SimPhoneSpec, ValidatorConfig
from spare.net.btauth import websocket_headers
from spare.phones.sim import PageLoadError, SimPhone, SimPhoneTimeouts, build_sim_phones
from spare.protocol.attest import (
    AttestationBundle,
    anchor_block,
    bundle_preimage,
    device_pub_from_spki,
    enroll_challenge,
    serial_challenge,
)
from spare.protocol.common import RAO_PER_TAO, b64e
from spare.protocol.devices import DeviceAnnouncement, DeviceStatus, HostInfo
from spare.protocol.hub import BundlePush, Hello, NonceSigned, ProbeWelcome, SignNonce
from spare.validator.service import ServiceOptions, ValidatorService
from spare.validator.status_api import EmbeddedServer

from .stub_gateway import StubGateway

TAO = RAO_PER_TAO
MOCK = Settings(network=Network.MOCK)
SIM_CA = SimCA.from_seed(b"spare-validator-tests")
TAO_USD_UUSD = 400_000_000  # $400 per TAO
TIMING = {
    "ledger_period_s": 2.0, "ledger_grace_s": 0.5, "end_receipt_timeout_s": 0.5, "commit_deadline_s": 3.0,
    "settlement_periods": 2, "window_periods": 4, "attest_period_blocks": 400, "probe_interval_s": 1.0,
    "probe_timeout_s": 0.4, "hidden_job_interval_s": 20.0, "action_timeout_s": 3.0, "receipt_interval_s": 0.5,
    "clock_skew_tolerance_ms": 500, "weights_interval_blocks": 8,
}


class TestClock:
    """Gateway/chain/phone clock: real time plus an offset that tests advance (never backwards)."""

    __test__ = False

    def __init__(self) -> None:
        self.offset_ms = 0

    def __call__(self) -> int:
        return int(time.time() * 1000) + self.offset_ms

    def wall_ms(self) -> int:
        return self()

    def monotonic_ms(self) -> int:
        return int(time.monotonic() * 1000)


@dataclass
class Miner:
    keys: KeyBundle
    phones: list[SimPhone]
    host: ProbeHost | None = None

    @property
    def hotkey(self) -> str:
        return self.keys.hotkey_ss58


@dataclass
class World:
    """A started subnet on a fake chain, the stub gateway and the keys around them."""

    chain: FakeChain
    clock: TestClock
    netuid: int
    owner: KeyBundle
    validator: KeyBundle
    buyback: KeyBundle
    gateway_signer: object
    settings: Settings
    gateway: StubGateway
    loop: asyncio.AbstractEventLoop
    miners: list[Miner] = field(default_factory=list)
    service: ValidatorService | None = None  # the validator whose check pages the phones' browsers load

    @property
    def apb(self) -> int:
        return self.settings.timing.attest_period_blocks

    @property
    def period_ms(self) -> int:
        return self.settings.timing.ledger_period_ms

    async def add_miner(self, index: int, specs: list[SimPhoneSpec]) -> Miner:
        keys = dev_bundle(f"//Spare/Miner/{index}/Cold", f"//Spare/Miner/{index}", MOCK)
        await self.chain.fund(keys.coldkey_ss58, 100 * TAO)
        await self.chain.register(self.netuid, keys)
        phones = build_sim_phones(specs, None, ca=SIM_CA, clock=self.clock,
                                  timeouts=SimPhoneTimeouts(action_s=3, agent_s=0.3, session_s=5, attest_s=10,
                                                            status_s=1), fetch=self.fetch_page)
        miner = Miner(keys, phones)
        for phone in phones:
            await phone.open()
            chain_der = await phone.identity_chain(keys.hotkey_ss58)
            spki = _leaf_spki(chain_der[0])
            spec = await phone.spec()
            self.gateway.add_phone(phone, keys.hotkey_ss58, device_pub_from_spki(spki), spki, spec.model)
        self.miners.append(miner)
        return miner

    def fetch_page(self, url: str) -> str:
        """The phones' page loader (it runs on a worker thread): ``url``'s path from the validator's app."""
        service = self.service
        if service is None:
            raise PageLoadError("no validator serves check pages")

        async def get() -> httpx.Response:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=service.app),
                                         base_url="http://validator.test") as client:
                return await client.get(urlsplit(url).path)

        response = asyncio.run_coroutine_threadsafe(get(), self.loop).result(timeout=5)
        if response.status_code != 200:
            raise PageLoadError(f"HTTP {response.status_code}")
        return response.text

    async def advance(self, seconds: float, *, step_s: float = 0.5) -> None:
        """Move the synthetic clock forward in small steps; the gateway closes and commits periods on time."""
        remaining = seconds
        while remaining > 0:
            step = min(step_s, remaining)
            self.clock.offset_ms += int(step * 1000)
            remaining -= step
            await self.gateway.close_due()
        await self.chain.mine(3)  # past the finality lag, so the validator sees the commitments

    async def mine_to(self, block: int) -> None:
        head = await self.chain.current_block()
        if block > head:
            await self.chain.mine(block - head)

    async def enter_attest_period(self, period: int) -> None:
        """Mine until ``period``'s anchor block is finalized (finality lag 2)."""
        await self.mine_to(anchor_block(period, self.apb) + 3)

    async def current_attest_period(self) -> int:
        return await self.chain.current_block() // self.apb

    async def commit_device_set(self, miner: Miner, period: int, device_pubs: list[str]) -> None:
        from spare.crypto.merkle import sorted_ascii_root
        from spare.protocol.attest import device_set_payload

        payload = device_set_payload(period, len(device_pubs), sorted_ascii_root(device_pubs))
        result = await self.chain.commit(self.netuid, payload, miner.keys)
        assert result.success, result.message


def _leaf_spki(cert_der: bytes) -> bytes:
    cert = x509.load_der_x509_certificate(cert_der)
    return cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


async def build_world(tmp: Path, *, timing: dict[str, float] | None = None) -> World:
    clock = TestClock()
    chain = FakeChain(clock=clock, block_time_s=0.25)
    owner = dev_bundle("//Spare/Owner/Cold", "//Spare/Owner", MOCK)
    validator = dev_bundle("//Spare/Validator/Cold", "//Spare/Validator/1", MOCK)
    buyback = dev_bundle("//Spare/Buyback", None, MOCK)
    gateway_signer = keypair_from_dev_uri("//Spare/Gateway", MOCK)
    for key in (owner, validator, buyback):
        await chain.fund(key.coldkey_ss58, 5_000 * TAO)
    netuid = await chain.ensure_subnet(owner)
    await chain.register(netuid, validator)
    await chain.add_stake(netuid, validator, 100 * TAO)
    await chain.sudo_set(netuid, "weights_set_rate_limit", 0)
    await chain.sudo_set(netuid, "commit_reveal_weights_enabled", False)
    await chain.set_tao_usd(TAO_USD_UUSD)
    await chain.mine(12)  # one epoch: the validator gets its permit
    overrides = {**TIMING, **(timing or {})}
    settings = Settings(
        network=Network.MOCK, profile=Profile.TEST, netuid=netuid, timing_overrides=overrides,
        owner_hotkey=owner.hotkey_ss58, gateway_key=gateway_signer.ss58_address, buyback_coldkey=buyback.coldkey_ss58,
        gateway_url="http://gateway.test", data_dir=tmp / "data", instance="test", trust_anchors="sim",
        status_list="none", sim_root_spki_sha256=SIM_CA.root_spki_sha256,
        validator=ValidatorConfig(challenge_base_url="https://spare.test/c", listen="127.0.0.1:0",
                                  public_url="http://127.0.0.1:18720"))
    t = settings.timing
    gateway = StubGateway(chain=chain, netuid=netuid, owner=owner, gateway_signer=gateway_signer,
                          buyback_coldkey=buyback.coldkey_ss58, clock=clock, period_ms=t.ledger_period_ms,
                          grace_ms=int(t.ledger_grace_s * 1000), receipt_interval_ms=int(t.receipt_interval_s * 1000),
                          tolerance_ms=t.clock_skew_tolerance_ms)
    return World(chain, clock, netuid, owner, validator, buyback, gateway_signer, settings, gateway,
                 asyncio.get_running_loop())


def validator_service(world: World, state_dir: Path, **options: object) -> ValidatorService:
    defaults: dict[str, object] = dict(  # the sim root pin comes from world.settings
        chain=world.chain, signer=world.validator, gateway_transport=httpx.ASGITransport(app=world.gateway.app),
        state_dir=state_dir, serve_http=False, clock_ms=world.clock)
    defaults.update(options)
    world.service = ValidatorService(world.settings, ServiceOptions(**defaults))  # type: ignore[arg-type]
    return world.service


# ---------------------------------------------------------------------------------------------- bundles


async def make_bundle(world: World, miner: Miner, phone: SimPhone, period: int) -> AttestationBundle:
    anchor = anchor_block(period, world.apb)
    anchor_hash = await world.chain.block_hash(anchor)
    identity = await phone.identity_chain(miner.hotkey)
    proof = await phone.serial_attestation(anchor_hash, miner.hotkey)
    return AttestationBundle(
        miner_hotkey=miner.hotkey, device_pub=device_pub_from_spki(_leaf_spki(identity[0])), attest_period=period,
        anchor_block=anchor, anchor_block_hash=anchor_hash, identity_chain=[b64e(c) for c in identity],
        serial_chain=[b64e(c) for c in proof.serial_chain], identity_sig=b64e(proof.identity_sig),
        host=HostInfo(country="DE"), created_ms=world.clock())


async def keybox_bundle(world: World, hotkey: str, serial: str, period: int, *,
                        identity_key: ec.EllipticCurvePrivateKey | None = None) -> AttestationBundle:
    """A keybox-style bundle (both chains hang off the sim CA's one factory batch key) attesting any ``serial``, with
    ``identity_key`` as its K_id (a new one unless given)."""
    identity_key = identity_key or ec.generate_private_key(ec.SECP256R1())
    serial_key = ec.generate_private_key(ec.SECP256R1())
    device = SimDevice(serial=serial)
    keybox = ChainOptions(factory=True)
    now = datetime.now(UTC)
    identity = SIM_CA.make_identity_chain(identity_key.public_key(), challenge=enroll_challenge(hotkey),
                                          device=device, now=now, options=keybox)
    anchor = anchor_block(period, world.apb)
    anchor_hash = await world.chain.block_hash(anchor)
    identity_spki = _spki(identity_key)
    serial_chain = SIM_CA.make_serial_chain(serial_key.public_key(), device=device, now=now, options=keybox,
                                            challenge=serial_challenge(anchor_hash, hotkey, identity_spki))
    signature = identity_key.sign(bundle_preimage(anchor_hash, hotkey, _spki(serial_key)), ec.ECDSA(hashes.SHA256()))
    return AttestationBundle(miner_hotkey=hotkey, device_pub=device_pub_from_spki(identity_spki), attest_period=period,
                             anchor_block=anchor, anchor_block_hash=anchor_hash,
                             identity_chain=[b64e(c) for c in identity], serial_chain=[b64e(c) for c in serial_chain],
                             identity_sig=b64e(signature), host=HostInfo(country="DE"), created_ms=world.clock())


def _spki(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


async def announcement(miner: Miner, phone: SimPhone) -> DeviceAnnouncement:
    identity = await phone.identity_chain(miner.hotkey)
    return DeviceAnnouncement(device_pub=device_pub_from_spki(_leaf_spki(identity[0])), spec=await phone.spec(),
                              host=HostInfo(country="DE"), status=DeviceStatus.AVAILABLE,
                              identity_chain=[b64e(c) for c in identity])


async def device_pub_of(miner: Miner, phone: SimPhone) -> str:
    return device_pub_from_spki(_leaf_spki((await phone.identity_chain(miner.hotkey))[0]))


# ---------------------------------------------------------------------------------------------- probe link


class ProbeHost:
    """An in-test miner host speaking the probe link (no spare.miner import). ``mode``: sign, garbage, silent, or
    dodge (closes its link instead of answering a nonce)."""

    def __init__(self, url: str, miner: Miner, validator_hotkey: str, *, mode: str = "sign") -> None:
        self.url = url
        self.miner = miner
        self.validator_hotkey = validator_hotkey
        self.mode = mode
        self.ws: websockets.ClientConnection | None = None
        self.welcome: ProbeWelcome | None = None
        self.sign_requests = 0
        self._reader: asyncio.Task[None] | None = None
        self._phones: dict[str, SimPhone] = {}

    async def connect(self, *, hello_hotkey: str | None = None, extra: list[DeviceAnnouncement] | None = None) -> None:
        headers = websocket_headers(self.miner.keys, self.url, receiver_ss58=self.validator_hotkey)
        self.ws = await websockets.connect(self.url, additional_headers=headers)
        self.welcome = ProbeWelcome.model_validate_json(await self.ws.recv())
        devices = []
        for phone in self.miner.phones:
            ann = await announcement(self.miner, phone)
            self._phones[ann.device_pub] = phone
            devices.append(ann)
        devices.extend(extra or [])
        hello = Hello(miner_hotkey=hello_hotkey or self.miner.hotkey, host_version="test", boot_ms=0, devices=devices)
        await self.ws.send(hello.model_dump_json())
        self._reader = asyncio.create_task(self._read())

    async def send_raw(self, text: str) -> None:
        assert self.ws is not None
        await self.ws.send(text)

    async def push(self, bundle: AttestationBundle) -> None:
        await self.send_raw(BundlePush(bundle=bundle).model_dump_json())

    async def _read(self) -> None:
        assert self.ws is not None
        with contextlib.suppress(websockets.ConnectionClosed):
            async for raw in self.ws:
                message = json.loads(raw)
                if message.get("type") == "sign_nonce":
                    self.sign_requests += 1
                    asyncio.create_task(self._answer(SignNonce.model_validate(message)))

    async def _answer(self, request: SignNonce) -> None:
        if self.mode == "silent":
            return
        if self.mode == "dodge":
            assert self.ws is not None
            await self.ws.close()
            return
        signature: str | None
        error = None
        if self.mode == "garbage":
            signature = b64e(b"\x30\x06\x02\x01\x01\x02\x01\x01")
        else:
            try:
                signature = b64e(await self._phones[request.device_pub].sign_nonce(request.nonce,
                                                                                   request.validator_hotkey))
            except Exception as exc:  # the phone dropped the nonce
                signature, error = None, type(exc).__name__
        answer = NonceSigned(req_id=request.req_id, device_pub=request.device_pub, nonce=request.nonce,
                             signature=signature, error=error)
        assert self.ws is not None
        with contextlib.suppress(websockets.ConnectionClosed):
            await self.ws.send(answer.model_dump_json())

    @property
    def closed(self) -> bool:
        return self.ws is None or self.ws.close_code is not None

    async def wait_closed(self, limit_s: float = 5.0) -> int | None:
        assert self.ws is not None
        with contextlib.suppress(websockets.ConnectionClosed, TimeoutError):
            async with asyncio.timeout(limit_s):
                await self.ws.wait_closed()
        return self.ws.close_code

    async def close(self) -> None:
        if self.ws is not None:
            await self.ws.close()
        if self._reader is not None:
            self._reader.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._reader


@contextlib.asynccontextmanager
async def serve(app: FastAPI) -> AsyncIterator[int]:
    """Serve ``app`` with uvicorn on a random localhost port."""
    import uvicorn

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = EmbeddedServer(uvicorn.Config(app, log_level="warning", lifespan="off"))
    task = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        for _ in range(500):
            if server.started:
                break
            await asyncio.sleep(0.01)
        assert server.started
        yield port
    finally:
        server.should_exit = True
        await task
        sock.close()


async def eventually(check: Callable[[], Awaitable[bool]], limit_s: float = 5.0, interval: float = 0.05) -> None:
    """Wait until ``check()`` is true (AssertionError after ``limit_s``)."""
    deadline = time.monotonic() + limit_s
    while time.monotonic() < deadline:
        if await check():
            return
        await asyncio.sleep(interval)
    raise AssertionError("condition not reached in time")
