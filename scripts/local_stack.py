"""Run the whole Spare demo on one machine as separate processes.

Processes (each configured only by its env file from ``scripts/bootstrap.py``, no CLI flags, and with its own log
under ``<run>/logs``):

* ``spare-fakechain`` (``--network mock``) or an existing subtensor localnet (``--network local``);
* the gateway (REST, MCP, hub, ledger, buybacks);
* two validators (probe links, bundle checks, probes, hidden jobs, ledger checks, weights);
* three miner hosts with simulated phones: miner 1 three honest phones, miner 2 two honest phones and a clone
  of a miner 1 serial, miner 3 one phone under an untrusted root and one that fails 30 % of its sessions.

Usage::

    .venv/bin/python -m scripts.local_stack --network mock --profile test
    .venv/bin/python -m scripts.local_stack --network local --profile demo --duration 300
    .venv/bin/python -m scripts.local_stack --kill-gateway-after 30 --outage 5
    .venv/bin/python -m scripts.local_stack --kill-gateway-after 30 --outage 2 --graceful

Ctrl-C (or SIGTERM) stops everything in reverse order: miners, validators, gateway, fake chain. Children run in
their own sessions, so the terminal's Ctrl-C reaches only this supervisor, which then shuts them down in order.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import os
import shutil
import signal
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

import httpx

if __package__ in (None, ""):  # run as a file: make ``scripts`` importable
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts import bootstrap  # noqa: E402
from scripts.devnet import MINERS, PLANS, VALIDATORS, Ports, read_env_file  # noqa: E402
from spare.chain import ChainError, chain_from_settings  # noqa: E402
from spare.config import Network, Profile  # noqa: E402

log = logging.getLogger("spare.local_stack")

REPO = Path(__file__).resolve().parent.parent
LOG_DIR = "logs"
STOP_TIMEOUT_S = 15.0
HEALTH_TIMEOUT_S = 60.0
PASS_THROUGH_SPARE_VARS = ("SPARE_FORBIDDEN_COLDKEYS",)


@dataclass
class Child:
    """One supervised process."""

    name: str
    argv: list[str]
    env: dict[str, str]
    log_path: Path
    health_url: str | None
    process: asyncio.subprocess.Process | None = None
    _log_file: IO[bytes] | None = field(default=None, repr=False)

    @property
    def running(self) -> bool:
        return self.process is not None and self.process.returncode is None

    def _open_log(self) -> IO[bytes]:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        handle = self.log_path.open("ab")  # closed in stop()
        self._log_file = handle
        return handle

    async def start(self) -> None:
        handle = self._open_log()
        self.process = await asyncio.create_subprocess_exec(
            *self.argv, env=self.env, cwd=str(REPO), stdout=handle, stderr=asyncio.subprocess.STDOUT,
            stdin=asyncio.subprocess.DEVNULL, start_new_session=True)
        log.info("started %s (pid %d), log %s", self.name, self.process.pid, self.log_path)

    async def wait_healthy(self, timeout_s: float = HEALTH_TIMEOUT_S) -> None:
        """Poll ``health_url`` until it answers 200 (fails fast if the process exits)."""
        if self.health_url is None:
            return
        deadline = time.monotonic() + timeout_s
        async with httpx.AsyncClient(timeout=2.0) as client:
            while True:
                if not self.running:
                    raise RuntimeError(f"{self.name} exited with code {self.returncode}; see {self.log_path}")
                with contextlib.suppress(httpx.HTTPError):
                    if (await client.get(self.health_url)).status_code == 200:
                        return
                if time.monotonic() > deadline:
                    raise TimeoutError(f"{self.name} not healthy after {timeout_s:.0f} s; see {self.log_path}")
                await asyncio.sleep(0.25)

    @property
    def returncode(self) -> int | None:
        return None if self.process is None else self.process.returncode

    async def stop(self, sig: int = signal.SIGTERM, timeout_s: float = STOP_TIMEOUT_S) -> None:
        """Signal the process, wait, and kill it if it does not exit in time."""
        if self.running:
            assert self.process is not None
            with contextlib.suppress(ProcessLookupError):
                self.process.send_signal(sig)
            try:
                await asyncio.wait_for(self.process.wait(), timeout_s)
            except TimeoutError:
                log.warning("%s did not stop in %.0f s: killing it", self.name, timeout_s)
                with contextlib.suppress(ProcessLookupError):
                    self.process.kill()
                await self.process.wait()
            log.info("%s stopped (code %s)", self.name, self.process.returncode)
        if self._log_file is not None:
            self._log_file.close()
            self._log_file = None


def child_env(file_env: Mapping[str, str]) -> dict[str, str]:
    """The process environment: ours without ``SPARE_*`` (so a shell setting cannot leak into the demo),
    then the bootstrap env file."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("SPARE_") or k in PASS_THROUGH_SPARE_VARS}
    env.update(file_env)
    env["PYTHONUNBUFFERED"] = "1"
    return env


def module(name: str, *args: str) -> list[str]:
    return [sys.executable, "-m", name, *args]


class Stack:
    """The supervised processes of one demo run."""

    def __init__(self, run_dir: Path, ports: Ports, network: Network, plan_profile: Profile) -> None:
        self.run_dir = run_dir
        self.ports = ports
        self.network = network
        self.plan = PLANS[plan_profile]
        self.logs = run_dir / LOG_DIR
        self.children: list[Child] = []

    def _env(self, process: str) -> dict[str, str]:
        return child_env(read_env_file(self.run_dir / bootstrap.ENV_DIR / f"{process}.env"))

    def fakechain(self) -> Child:
        args = ["--port", str(self.ports.fakechain), "--block-time", str(self.plan.fake_block_time_s)]
        return Child("fakechain", module("spare.chain.fake_server", *args), child_env({}),
                     self.logs / "fakechain.log", f"http://127.0.0.1:{self.ports.fakechain}/healthz")

    def gateway(self) -> Child:
        """The gateway; its env file names the trust file, the sim root pin and the website's origins."""
        return Child("gateway", module("spare.gateway.main"), self._env("gateway"), self.logs / "gateway.log",
                     f"http://127.0.0.1:{self.ports.gateway}/healthz")

    def validator(self, index: int) -> Child:
        """A validator; its env file pins the shared sim CA's root (``SPARE_SIM_ROOT_SPKI_SHA256``)."""
        name = VALIDATORS[index - 1].name
        return Child(name, module("spare.validator.main"), self._env(name), self.logs / f"{name}.log",
                     f"http://127.0.0.1:{self.ports.validator(index)}/healthz")

    def miner(self, index: int) -> Child:
        """A miner host. Its env file lists both validators as static probe links (``SPARE_MINER__VALIDATORS``): a
        localnet refuses loopback axons (``InvalidIpAddress``), so metagraph discovery finds none there."""
        name = MINERS[index - 1].name
        return Child(name, module("spare.miner.main"), self._env(name), self.logs / f"{name}.log",
                     f"http://127.0.0.1:{self.ports.miner(index)}/healthz")

    async def launch(self, child: Child) -> Child:
        await child.start()
        self.children.append(child)
        await child.wait_healthy()
        return child

    async def stop_all(self) -> None:
        for child in reversed(self.children):
            await child.stop()
        self.children.clear()

    def exited(self) -> list[Child]:
        return [c for c in self.children if not c.running]


async def check_localnet(endpoint: str) -> None:
    """Fail early with a clear message when no localnet answers."""
    settings = bootstrap.dev_settings(Network.LOCAL, endpoint, PLANS[Profile.DEMO])
    chain = chain_from_settings(settings)
    try:
        await chain.connect()
        await chain.current_block()
    except ChainError as exc:
        raise SystemExit(f"no subtensor localnet at {endpoint} ({type(exc).__name__}); start it first (see "
                         "docs/dev/running-locally.md)") from None
    finally:
        await chain.close()


async def wait_for_device_set(stack: Stack, miner_index: int, timeout_s: float = 60.0) -> None:
    """Miner 1 must commit its device set before miner 2 joins, so it is the clone's keeper everywhere."""
    url = f"http://127.0.0.1:{stack.ports.miner(miner_index)}/v1/status"
    deadline = time.monotonic() + timeout_s
    async with httpx.AsyncClient(timeout=2.0) as client:
        while time.monotonic() < deadline:
            with contextlib.suppress(httpx.HTTPError, ValueError):
                status = (await client.get(url)).json()
                if any(p.get("attested_period") is not None for p in status.get("phones", [])):
                    await asyncio.sleep(2 * max(0.25, stack.plan.fake_block_time_s))
                    return
            await asyncio.sleep(0.5)
    log.warning("miner %d did not attest within %.0f s; starting the other miners anyway", miner_index, timeout_s)


async def outage(stack: Stack, gateway: Child, after_s: float, outage_s: float, stop: asyncio.Event, *,
                 graceful: bool = False) -> None:
    """Stop the gateway after ``after_s`` and restart it ``outage_s`` later: SIGKILL (no graceful shutdown), or with
    ``graceful`` SIGTERM (the gateway's own shutdown, as on a deploy)."""
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(stop.wait(), after_s)
        return
    if graceful:
        log.warning("stopping the gateway (SIGTERM) for %.0f s (restart scenario)", outage_s)
    else:
        log.warning("killing the gateway for %.0f s (outage scenario)", outage_s)
    await gateway.stop(signal.SIGTERM if graceful else signal.SIGKILL)
    stack.children.remove(gateway)
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(stop.wait(), outage_s)
        return
    restarted = stack.gateway()
    await stack.launch(restarted)
    stack.children.remove(restarted)
    stack.children.insert(1 if stack.network is Network.MOCK else 0, restarted)
    log.warning("gateway restarted")


async def run(args: argparse.Namespace) -> int:
    network, profile = Network(args.network), Profile(args.profile)
    ports = Ports()
    stack = Stack(args.run_dir, ports, network, profile)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    code = 0
    try:
        if not args.skip_bootstrap:  # before the fake chain starts, so its new log is not wiped with the old ones
            reset_state(args.run_dir, wipe=network is Network.MOCK or args.reset)
        if network is Network.MOCK:
            await stack.launch(stack.fakechain())
        else:
            await check_localnet(args.endpoint or bootstrap.default_endpoint(network, ports))
        if not args.skip_bootstrap:
            await bootstrap.run(argparse.Namespace(network=args.network, endpoint=args.endpoint,
                                                   profile=args.profile, run_dir=args.run_dir,
                                                   no_gamma=args.no_gamma), ports)
        gateway = await stack.launch(stack.gateway())
        for index in range(1, len(VALIDATORS) + 1):
            await stack.launch(stack.validator(index))
        await stack.launch(stack.miner(1))
        await wait_for_device_set(stack, 1)
        for index in range(2, len(MINERS) + 1):
            await stack.launch(stack.miner(index))
        print_summary(stack)
        tasks = []
        if args.kill_gateway_after is not None:
            tasks.append(asyncio.create_task(outage(stack, gateway, args.kill_gateway_after, args.outage, stop,
                                                    graceful=args.graceful)))
        code = await supervise(stack, stop, args.duration)
        for task in tasks:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
    except (RuntimeError, TimeoutError, ChainError) as exc:
        log.error("%s", exc)
        code = 1
    finally:
        await stack.stop_all()
    return code


def reset_state(run_dir: Path, *, wipe: bool) -> None:
    """Remove the per-process state (databases, phone keys, logs) of an earlier run.

    A fresh fake chain has none of the commitments an old gateway database refers to, so mock runs always start
    clean; on a localnet that keeps running, ``--reset`` is needed only after the container was restarted.
    """
    if not wipe:
        return
    for name in (bootstrap.DATA_DIR, LOG_DIR):
        target = run_dir / name
        if target.exists():
            shutil.rmtree(target)
            log.info("removed %s", target)


async def supervise(stack: Stack, stop: asyncio.Event, duration_s: float | None) -> int:
    """Wait for Ctrl-C / SIGTERM, ``duration_s`` or a crashed child (returns 1 then)."""
    deadline = None if duration_s is None else time.monotonic() + duration_s
    while not stop.is_set():
        crashed = stack.exited()
        if crashed:
            for child in crashed:
                log.error("%s exited with code %s; see %s", child.name, child.returncode, child.log_path)
            return 1
        if deadline is not None and time.monotonic() > deadline:
            return 0
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), 1.0)
    return 0


def print_summary(stack: Stack) -> None:
    ports = stack.ports
    lines = [
        "Spare demo is up (Ctrl-C stops everything):",
        f"  gateway     http://127.0.0.1:{ports.gateway}   (REST /v1, MCP /mcp, /v1/network/stats)",
        *(f"  {r.name} http://127.0.0.1:{ports.validator(i)}/v1/status" for i, r in enumerate(VALIDATORS, 1)),
        *(f"  {r.name}     http://127.0.0.1:{ports.miner(i)}/v1/status" for i, r in enumerate(MINERS, 1)),
        f"  logs        {stack.logs}/",
        f"  renter      .venv/bin/python -m scripts.demo_renter --run-dir {stack.run_dir}",
    ]
    print("\n".join(lines), flush=True)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="local_stack", description="Run the Spare demo as local processes.")
    parser.add_argument("--network", choices=["mock", "local"], default="mock")
    parser.add_argument("--endpoint", help="localnet endpoint (default ws://127.0.0.1:9944)")
    parser.add_argument("--profile", choices=[p.value for p in PLANS], default=Profile.TEST.value,
                        help="timing plan of the dev network (scripts/devnet.py PLANS)")
    parser.add_argument("--run-dir", type=Path, default=Path(".spare-data/run"))
    parser.add_argument("--skip-bootstrap", action="store_true",
                        help="localnet only: reuse the chain state and run dir of an earlier bootstrap")
    parser.add_argument("--reset", action="store_true",
                        help="localnet: wipe the run dir's process state first (always done on mock)")
    parser.add_argument("--no-gamma", action="store_true", help="leave the gamma rail off the gateway")
    parser.add_argument("--duration", type=float, help="stop after this many seconds (default: until Ctrl-C)")
    parser.add_argument("--kill-gateway-after", type=float, metavar="S",
                        help="outage scenario: SIGKILL the gateway after S seconds, restart it after --outage")
    parser.add_argument("--outage", type=float, default=None, metavar="S",
                        help="outage length in seconds (default: two ledger periods)")
    parser.add_argument("--graceful", action="store_true",
                        help="with --kill-gateway-after: stop the gateway with SIGTERM (its graceful shutdown, as on a "
                             "deploy) instead of SIGKILL")
    args = parser.parse_args(argv)
    if args.graceful and args.kill_gateway_after is None:
        parser.error("--graceful needs --kill-gateway-after")
    if args.network == "local" and args.profile == "test":
        parser.error("the test profile is for the fake chain; use --profile demo on a localnet")
    if args.network == "mock" and args.skip_bootstrap:
        parser.error("a fresh fake chain needs a bootstrap; --skip-bootstrap is for a running localnet")
    if args.outage is None:
        from spare.config import PROFILES

        args.outage = 2 * PROFILES[Profile(args.profile)].ledger_period_s + 1
    args.run_dir = args.run_dir.resolve()
    return args


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    return asyncio.run(run(parse_args(argv)))


if __name__ == "__main__":
    raise SystemExit(main())
