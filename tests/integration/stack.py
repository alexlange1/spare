"""The whole Spare system in one pytest process: a FakeChain bootstrapped by ``scripts.bootstrap``, the gateway app
served by uvicorn, three miner hosts with SimPhones and two validators, each configured from the ``.env`` file
the bootstrap wrote for it (the same files ``scripts/local_stack.py`` hands to separate processes).

Only dev URIs on an in-memory chain; ports are random free localhost ports.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import socket
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from fastapi import FastAPI

from scripts.bootstrap import SIMCA_DIR, TRUST_FILE, ChainPlan, bootstrap_chain, dev_settings, write_run_dir
from scripts.devnet import MINERS, PLANS, VALIDATORS, Identities, Ports, ProfilePlan
from spare.attestation.simca import SimCA
from spare.chain.fake import FakeChain, wall_clock_ms
from spare.config import Network, Profile, Settings
from spare.gateway.app import begin_shutdown, create_app
from spare.gateway.context import Gateway
from spare.gateway.main import WS_SETTINGS, GatewayServer
from spare.miner.host import MinerHost
from spare.miner.main import build_transports, host_options, load_signer
from spare.validator.service import ServiceOptions, ValidatorService, signer_from_settings

# The validators' random hidden-job loop is effectively off: the test drives identical jobs on both validators,
# so their reliability inputs (and therefore their weights) are comparable.
INPROCESS_TIMING = {"hidden_job_interval_s": 1_000_000.0, "lease_reconnect_grace_s": 2.0}
CA_SEED = b"spare-integration-ca"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def until(predicate: Callable[[], Any], within: float = 10.0, interval: float = 0.05,
                what: str = "condition") -> Any:
    """Poll ``predicate`` (sync or async) until it returns something truthy."""
    deadline = time.monotonic() + within
    while True:
        value = predicate()
        if asyncio.iscoroutine(value):
            value = await value
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not met within {within} s")
        await asyncio.sleep(interval)


@dataclass
class ServedGateway:
    """The gateway app on a uvicorn server bound to a fixed localhost port (so it can be restarted)."""

    settings: Settings
    chain: FakeChain
    kwargs: dict[str, Any]
    port: int
    app: FastAPI | None = None
    server: uvicorn.Server | None = None
    task: asyncio.Task[None] | None = None
    sock: socket.socket | None = None

    @property
    def gw(self) -> Gateway:
        assert self.app is not None, "gateway is down"
        gateway: Gateway = self.app.state.gateway
        return gateway

    @property
    def up(self) -> bool:
        return self.server is not None

    async def start(self) -> None:
        self.app = create_app(self.settings, self.chain, manage_chain=False, **self.kwargs)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", self.port))
        config = uvicorn.Config(self.app, log_level="warning", lifespan="on", timeout_graceful_shutdown=2,
                                **WS_SETTINGS)
        app = self.app
        self.server = GatewayServer(config, before_shutdown=lambda: begin_shutdown(app))  # as spare-gateway runs it
        self.task = asyncio.create_task(self.server.serve(sockets=[sock]), name="gateway")
        self.sock = sock
        await until(lambda: self._started(), within=15, what="gateway start")

    def _started(self) -> bool:
        assert self.server is not None and self.task is not None
        if self.task.done():
            self.task.result()
        return bool(self.server.started)

    async def stop(self) -> None:
        if self.server is not None and self.task is not None:
            self.server.should_exit = True
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.wait_for(self.task, 20)
        if self.sock is not None:
            self.sock.close()
        self.server = self.task = self.app = self.sock = None


@dataclass
class RunningValidator:
    service: ValidatorService
    stop: asyncio.Event = field(default_factory=asyncio.Event)
    task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        await self.service.start()
        self.task = asyncio.create_task(self.service.run(self.stop), name=f"validator-{self.service.hotkey[:6]}")

    async def close(self) -> None:
        self.stop.set()
        if self.task is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self.task, 15)
        await self.service.close()


@dataclass
class Stack:
    """Everything the integration test drives."""

    tmp: Path
    chain: FakeChain
    ids: Identities
    plan: ProfilePlan
    ports: Ports
    env_files: dict[str, Path]
    ca: SimCA
    gateway: ServedGateway
    validators: list[RunningValidator] = field(default_factory=list)
    miners: dict[str, MinerHost] = field(default_factory=dict)
    clients: list[httpx.AsyncClient] = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.ports.gateway}"

    def settings_for(self, process: str) -> Settings:
        """The settings a separate process would read from its bootstrap env file."""
        return Settings(_env_file=self.env_files[process])  # type: ignore[call-arg]

    def client(self, api_key: str | None = None) -> httpx.AsyncClient:
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        client = httpx.AsyncClient(base_url=self.url, headers=headers, timeout=60)
        self.clients.append(client)
        return client

    async def start_miner(self, name: str) -> MinerHost:
        settings = self.settings_for(name)
        signer = load_signer(settings.miner.key, settings)
        options = host_options(settings, signer)  # static probe links from SPARE_MINER__VALIDATORS, plus discovery
        options = dataclasses.replace(options, backoff_base_s=0.1, backoff_cap_s=0.5, probe_refresh_s=1.0,
                                      health_interval_s=0.5)
        host = MinerHost(options, self.chain, build_transports(settings, options.state_dir))
        await host.start()
        self.miners[name] = host
        return host

    async def stop_miner(self, name: str) -> None:
        await self.miners.pop(name).stop()

    async def close(self) -> None:
        for client in self.clients:
            await client.aclose()
        for host in list(self.miners.values()):
            with contextlib.suppress(Exception):
                await host.stop()
        await self.gateway.stop()
        for validator in self.validators:
            with contextlib.suppress(Exception):
                await validator.close()
        await self.chain.close()


async def build_stack(tmp: Path, *, profile: Profile = Profile.TEST,
                      on_progress: Callable[[str], Awaitable[None]] | None = None) -> Stack:
    """Bootstrap the chain, write the run dir, start the gateway and both validators (miners start later)."""
    base = PLANS[profile]
    plan = dataclasses.replace(base, timing_overrides={**base.timing_overrides, **INPROCESS_TIMING})
    chain = FakeChain(block_time_s=plan.fake_block_time_s, auto_mine=True, clock=wall_clock_ms)
    await chain.connect()
    ports = Ports(fakechain=0, gateway=free_port(), validators=(free_port(), free_port()),
                  miner_status=(free_port(), free_port(), free_port()))
    settings = dev_settings(Network.MOCK, "memory://", plan)
    ids = await bootstrap_chain(chain, chain, settings, ChainPlan(plan, service_url=f"http://127.0.0.1:{ports.gateway}",
                                                                   permit_timeout_s=30))
    ca = SimCA.from_seed(CA_SEED)
    run_dir = tmp / "run"
    env_files = write_run_dir(run_dir, settings, ids, plan, ports, ca=ca)
    # Every process is configured by its env file alone: the sim root pin, the trust file and the probe links.
    gateway_settings = Settings(_env_file=env_files["gateway"])  # type: ignore[call-arg]
    assert gateway_settings.sim_root_spki_sha256 == ca.root_spki_sha256
    assert gateway_settings.gateway.trust_file == (run_dir / TRUST_FILE).resolve()
    gateway = ServedGateway(gateway_settings, chain, {}, ports.gateway)
    stack = Stack(tmp, chain, ids, plan, ports, env_files, ca, gateway)
    assert SimCA.load(run_dir / SIMCA_DIR).root_spki_sha256 == ca.root_spki_sha256
    await gateway.start()
    for role in VALIDATORS:
        vs = stack.settings_for(role.name)
        service = ValidatorService(vs, ServiceOptions(chain=chain, signer=signer_from_settings(vs), serve_http=True))
        validator = RunningValidator(service)
        await validator.start()
        stack.validators.append(validator)

    async def advertised() -> bool:
        graph = await chain.metagraph(ids.netuid)
        return all((n := graph.by_hotkey(hotkey)) is not None and n.axon for hotkey in ids.validators.values())

    await until(advertised, within=15, what="validator probe endpoints on chain")
    return stack


MINER_NAMES = tuple(role.name for role in MINERS)
