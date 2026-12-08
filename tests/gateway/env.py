"""Test environment: a fake chain with a registered subnet, the gateway served by uvicorn on a random localhost
port, and in-test miner hosts with SimPhones. Only dev keys (``//Spare/...`` URIs) on the in-memory chain."""

from __future__ import annotations

import asyncio
import contextlib
import socket
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from fastapi import FastAPI

from spare.attestation.simca import SimCA
from spare.chain.fake import FakeChain, wall_clock_ms
from spare.chain.keys import KeyBundle, dev_bundle
from spare.config import (
    GatewayConfig,
    KeySpec,
    Network,
    Profile,
    Settings,
    SimPhoneSpec,
)
from spare.gateway.app import begin_shutdown, create_app
from spare.gateway.context import Gateway
from spare.gateway.main import WS_SETTINGS, GatewayServer
from spare.phones.sim import build_sim_phones
from spare.protocol.common import RAO_PER_TAO
from spare.protocol.ledger import Rail

from .host import TestHost

CA = SimCA.from_seed(b"spare-gateway-tests-ca")
OWNER_URI = "//Spare/Owner"
GATEWAY_KEY_URI = "//Spare/GatewayKey"
BUYBACK_URI = "//Spare/Buyback"
TAO_USD_UUSD = 400_000_000  # $400 per TAO
BLOCK_TIME_S = 0.05
ATTEST_PERIOD_BLOCKS = 400
DEV = Settings(network=Network.MOCK)


async def until(predicate: Callable[[], Any], within: float = 5.0, interval: float = 0.05) -> Any:
    """Poll ``predicate`` (sync or async) until it returns something truthy; fail after ``within`` seconds."""
    deadline = time.monotonic() + within
    while True:
        value = predicate()
        if asyncio.iscoroutine(value):
            value = await value
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError("condition not met in time")
        await asyncio.sleep(interval)


def make_settings(data_dir: Path, port: int, *, rails: list[Rail] | None = None,
                  validator_hotkeys: list[str] | None = None, timing: dict[str, float] | None = None,
                  gateway_extra: dict[str, Any] | None = None, **extra: Any) -> Settings:
    return Settings(
        network=Network.MOCK, profile=Profile.TEST, data_dir=data_dir, instance="t", netuid=2,
        timing_overrides={"attest_period_blocks": ATTEST_PERIOD_BLOCKS, **(timing or {})},
        trust_anchors="sim", status_list="none", sim_root_spki_sha256=CA.root_spki_sha256,
        gateway=GatewayConfig(listen=f"127.0.0.1:{port}", public_url=f"http://127.0.0.1:{port}",
                              owner=KeySpec(dev_uri=OWNER_URI), signing_key=KeySpec(dev_uri=GATEWAY_KEY_URI),
                              buyback=KeySpec(dev_uri=BUYBACK_URI), rails=rails or [Rail.FAKE, Rail.GAMMA],
                              validator_hotkeys=validator_hotkeys or [], **(gateway_extra or {})),
        **extra)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@dataclass
class Env:
    tmp: Path
    chain: FakeChain
    netuid: int
    owner: KeyBundle
    miners: list[KeyBundle]
    validator: KeyBundle
    stranger: KeyBundle
    port: int
    settings: Settings
    app_kwargs: dict[str, Any] = field(default_factory=dict)
    app: FastAPI | None = None
    server: uvicorn.Server | None = None
    task: asyncio.Task[None] | None = None
    sock: socket.socket | None = None
    hosts: list[TestHost] = field(default_factory=list)
    clients: list[httpx.AsyncClient] = field(default_factory=list)

    # ------------------------------------------------------------------ setup

    @classmethod
    async def create(cls, tmp: Path, *, settings_kwargs: dict[str, Any] | None = None,
                     app_kwargs: dict[str, Any] | None = None) -> Env:
        chain = FakeChain(block_time_s=BLOCK_TIME_S, auto_mine=True, clock=wall_clock_ms)
        await chain.connect()
        owner = dev_bundle(OWNER_URI, OWNER_URI, DEV)
        await chain.fund(owner.coldkey_ss58, 2_000 * RAO_PER_TAO)
        netuid = await chain.ensure_subnet(owner)
        miners = [dev_bundle(f"//Spare/MinerCold/{i}", f"//Spare/Miner/{i}", DEV) for i in range(3)]
        validator = dev_bundle("//Spare/ValidatorCold", "//Spare/Validator", DEV)
        stranger = dev_bundle("//Spare/Stranger", "//Spare/Stranger", DEV)
        for who in [*miners, validator]:
            await chain.fund(who.coldkey_ss58, 100 * RAO_PER_TAO)
            await chain.register(netuid, who)
        buyback = dev_bundle(BUYBACK_URI, None, DEV)
        await chain.fund(buyback.coldkey_ss58, 1_000 * RAO_PER_TAO)
        await chain.set_tao_usd(TAO_USD_UUSD)
        port = free_port()
        settings = make_settings(tmp / "data", port, **(settings_kwargs or {}))
        env = cls(tmp=tmp, chain=chain, netuid=netuid, owner=owner, miners=miners, validator=validator,
                  stranger=stranger, port=port, settings=settings, app_kwargs=dict(app_kwargs or {}))
        await env.start_gateway()
        return env

    async def start_gateway(self) -> None:
        kwargs = {"manage_chain": False, **self.app_kwargs}  # the sim root pin comes from the settings
        self.app = create_app(self.settings, self.chain, **kwargs)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", self.port))
        config = uvicorn.Config(self.app, log_level="warning", lifespan="on", timeout_graceful_shutdown=2,
                                **WS_SETTINGS)  # the production gateway's WebSocket settings
        app = self.app
        self.server = GatewayServer(config, before_shutdown=lambda: begin_shutdown(app))  # as spare-gateway runs it
        self.task = asyncio.create_task(self.server.serve(sockets=[sock]))
        deadline = time.monotonic() + 10
        while not self.server.started:
            if self.task.done():
                self.task.result()
            if time.monotonic() > deadline:
                raise AssertionError("gateway did not start")
            await asyncio.sleep(0.01)
        self.sock = sock

    async def stop_gateway(self) -> None:
        if self.server is not None and self.task is not None:
            self.server.should_exit = True
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.wait_for(self.task, 15)
        if self.sock is not None:
            self.sock.close()
        self.server = self.task = self.app = self.sock = None

    async def restart_gateway(self) -> None:
        await self.stop_gateway()
        await self.start_gateway()

    async def close(self) -> None:
        for client in self.clients:
            await client.aclose()
        for host in self.hosts:
            with contextlib.suppress(Exception):
                await host.stop()
        await self.stop_gateway()
        await self.chain.close()

    # ------------------------------------------------------------------ access

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def hub_url(self) -> str:
        return f"ws://127.0.0.1:{self.port}/v1/hub"

    @property
    def gw(self) -> Gateway:
        assert self.app is not None
        gateway: Gateway = self.app.state.gateway
        return gateway

    def client(self, api_key: str | None = None) -> httpx.AsyncClient:
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        client = httpx.AsyncClient(base_url=self.url, headers=headers, timeout=30)
        self.clients.append(client)
        return client

    async def renter(self, topup_uusd: int = 10_000_000) -> tuple[str, httpx.AsyncClient]:
        """A new account with a fake top-up; returns (api_key, authenticated client)."""
        created = (await self.client().post("/v1/accounts")).json()
        client = self.client(created["api_key"])
        if topup_uusd:
            response = await client.post("/v1/topups", json={"rail": "fake", "amount_uusd": topup_uusd})
            assert response.status_code == 200, response.text
        return created["api_key"], client

    async def add_host(self, miner: int, specs: list[SimPhoneSpec], *, country: str = "DE") -> TestHost:
        phones = build_sim_phones(specs, None, ca=CA)
        host = TestHost(ws_url=self.hub_url, miner=self.miners[miner], owner_hotkey=self.owner.hotkey_ss58,
                        phones=phones, chain=self.chain, attest_period_blocks=ATTEST_PERIOD_BLOCKS,
                        receipt_interval_s=self.settings.timing.receipt_interval_s, country=country)
        self.hosts.append(host)
        await host.start()
        return host

    async def admitted(self, count: int, within: float = 5.0) -> None:
        await until(lambda: len(self.gw.registry.online()) == count, within)


EnvFactory = Callable[..., Awaitable[Env]]


def phone(index: int, model: str = "Pixel 8a", **kw: Any) -> SimPhoneSpec:
    return SimPhoneSpec(index=index, model=model, action_latency_ms=0, **kw)


async def standard_hosts(env: Env) -> tuple[TestHost, TestHost]:
    """Host A (miner 0, DE): Pixel 8a + Pixel 9. Host B (miner 1, US): Pixel 8a."""
    a = await env.add_host(0, [phone(0), phone(1, "Pixel 9")])
    b = await env.add_host(1, [phone(2)], country="US")
    await env.admitted(3)
    return a, b
