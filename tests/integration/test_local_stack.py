"""The multi-process demo: ``scripts/local_stack.py`` on the fake chain with the example renter (REST and MCP).

Slow (about 45 s): it starts the fake chain server, the gateway, two validators and three miners as separate
processes on the fixed demo ports, so it is skipped when one of those ports is taken.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import sys
import time
from pathlib import Path

import httpx
import pytest

from scripts import local_stack
from scripts.bootstrap import TRUST_FILE, dev_settings, write_run_dir
from scripts.devnet import (
    BUYBACK_URI,
    GATEWAY_KEY_URI,
    MINERS,
    OWNER,
    PLANS,
    VALIDATORS,
    Identities,
    Ports,
    read_env_file,
    write_env_file,
)
from scripts.local_stack import Child, child_env, parse_args
from spare.attestation.simca import SimCA
from spare.chain.keys import dev_bundle, keypair_from_dev_uri
from spare.config import Network, Profile, Settings
from spare.protocol.hub import NONCES_PER_PROBE_INTERVAL

REPO = Path(__file__).resolve().parents[2]


def _ports_free(ports: Ports) -> bool:
    for port in (ports.fakechain, ports.gateway, *ports.validators, *ports.miner_status):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return False
    return True


def test_env_files_round_trip_and_refuse_quotes(tmp_path: Path) -> None:
    env = {"SPARE_MINER__SIM_PHONES": json.dumps([{"index": 0, "model": "Pixel 9"}]), "SPARE_NETUID": "2"}
    write_env_file(tmp_path / "a.env", env)
    assert read_env_file(tmp_path / "a.env") == env
    with pytest.raises(ValueError):
        write_env_file(tmp_path / "b.env", {"X": "it's"})


def test_env_files_configure_every_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The bootstrap's env files carry what used to be CLI flags: the sim root pin, the trust file, the website's
    origins and the miners' probe links."""
    monkeypatch.chdir(tmp_path)
    for name in [n for n in os.environ if n.startswith("SPARE_")]:
        monkeypatch.delenv(name)
    plan = PLANS[Profile.TEST]
    settings = dev_settings(Network.MOCK, "http://127.0.0.1:8790", plan)
    owner = OWNER.bundle(settings)
    ids = Identities(network=Network.MOCK, chain_endpoint="http://127.0.0.1:8790", netuid=2,
                     owner_hotkey=owner.hotkey_ss58, owner_coldkey=owner.coldkey_ss58,
                     gateway_key=keypair_from_dev_uri(GATEWAY_KEY_URI, settings).ss58_address,
                     buyback_coldkey=dev_bundle(BUYBACK_URI, None, settings).coldkey_ss58,
                     validators={r.name: r.bundle(settings).hotkey_ss58 for r in VALIDATORS},
                     miners={r.name: r.bundle(settings).hotkey_ss58 for r in MINERS}, uids={})
    ca = SimCA.from_seed(b"spare-devnet-env-test")
    ports = Ports()
    files = write_run_dir(tmp_path / "run", settings, ids, plan, ports, ca=ca)
    gateway = Settings(_env_file=files["gateway"])  # type: ignore[call-arg]
    assert (gateway.trust_anchors, gateway.status_list, gateway.sim_root_spki_sha256) == ("sim", "none",
                                                                                         ca.root_spki_sha256)
    trust_file = gateway.gateway.trust_file
    assert trust_file == (tmp_path / "run" / TRUST_FILE).resolve() and trust_file.exists()
    assert gateway.gateway.allowed_origins == ["http://localhost:3400", "http://127.0.0.1:3400"]
    for i, role in enumerate(VALIDATORS, start=1):
        validator = Settings(_env_file=files[role.name])  # type: ignore[call-arg]
        assert validator.sim_root_spki_sha256 == ca.root_spki_sha256 and validator.trust_anchors == "sim"
        assert validator.validator.effective_challenge_base_url == f"http://127.0.0.1:{ports.validator(i)}/c"
    links = {ids.validators[r.name]: f"ws://127.0.0.1:{ports.validator(i)}" for i, r in enumerate(VALIDATORS, 1)}
    for role in MINERS:
        miner = Settings(_env_file=files[role.name])  # type: ignore[call-arg]
        assert miner.miner.validators == links and miner.miner.discover_validators
        timing = miner.timing
        assert (timing.ledger_grace_s, timing.commit_deadline_s, timing.attest_period_blocks) == (0.5, 1.4, 200)
    assert all("SPARE_VALIDATOR__TRUST_ANCHORS" not in path.read_text() for path in files.values())


async def test_a_mock_run_wipes_the_old_state_before_the_fake_chain_starts(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The wipe of an earlier run's logs must not take the new fake chain's log with it."""
    run_dir = tmp_path / "run"
    old_log = run_dir / "logs" / "gateway.log"
    old_log.parent.mkdir(parents=True)
    old_log.write_text("an earlier run\n")

    async def start(child: Child) -> None:  # opens the log like a real start, spawns nothing
        child._open_log()

    async def healthy(child: Child, timeout_s: float = 0.0) -> None:
        return None

    async def stop_after_the_chain(args: object, ports: Ports) -> None:
        raise RuntimeError("stopped by the test")

    monkeypatch.setattr(Child, "start", start)
    monkeypatch.setattr(Child, "wait_healthy", healthy)
    monkeypatch.setattr(local_stack.bootstrap, "run", stop_after_the_chain)
    assert await local_stack.run(parse_args(["--run-dir", str(run_dir)])) == 1
    assert not old_log.exists()
    assert (run_dir / "logs" / "fakechain.log").exists()


@pytest.mark.parametrize("profile", list(PLANS))
def test_every_plan_leaves_hosts_room_beside_the_gateways_liveness_nonces(profile: Profile,
                                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    """The gateway asks each phone for a liveness proof twice per probe interval, as in every profile. The test plan's
    2 s probes with the test profile's own 0.5 s liveness interval took a host's whole nonce budget for the gateway."""
    for name in [n for n in os.environ if n.startswith("SPARE_")]:
        monkeypatch.delenv(name)
    timing = dev_settings(Network.MOCK, "http://127.0.0.1:8790", PLANS[profile]).timing
    assert timing.probe_interval_s / timing.liveness_interval_s <= NONCES_PER_PROBE_INTERVAL / 2


def test_children_never_inherit_spare_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SPARE_NETWORK", "finney")
    monkeypatch.setenv("SPARE_FORBIDDEN_COLDKEYS", "5Forbidden")
    env = child_env({"SPARE_NETUID": "2"})
    assert "SPARE_NETWORK" not in env and env["SPARE_FORBIDDEN_COLDKEYS"] == "5Forbidden"
    assert env["SPARE_NETUID"] == "2" and env["PYTHONUNBUFFERED"] == "1"


def test_cli_guards() -> None:
    with pytest.raises(SystemExit):
        parse_args(["--network", "local", "--profile", "test"])
    with pytest.raises(SystemExit):
        parse_args(["--network", "mock", "--skip-bootstrap"])
    with pytest.raises(SystemExit):
        parse_args(["--graceful"])
    args = parse_args(["--profile", "test", "--run-dir", "x"])
    assert args.outage == 5.0 and args.run_dir.is_absolute() and not args.graceful
    assert parse_args(["--kill-gateway-after", "30", "--outage", "2", "--graceful"]).graceful


async def _run(*argv: str, timeout_s: float) -> tuple[int, str]:
    process = await asyncio.create_subprocess_exec(sys.executable, *argv, cwd=str(REPO),
                                                   stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    out, _ = await asyncio.wait_for(process.communicate(), timeout_s)
    return process.returncode or 0, out.decode(errors="replace")


async def _phones_online(url: str, count: int, within_s: float) -> None:
    deadline = time.monotonic() + within_s
    async with httpx.AsyncClient(timeout=2) as client:
        while time.monotonic() < deadline:
            try:
                if (await client.get(f"{url}/v1/network/stats")).json().get("phones_online") == count:
                    return
            except (httpx.HTTPError, ValueError):
                pass
            await asyncio.sleep(0.5)
    raise AssertionError(f"{count} phones not online within {within_s} s")


@pytest.mark.slow
async def test_local_stack_runs_the_demo_and_stops_cleanly(tmp_path: Path) -> None:
    ports = Ports()
    if not _ports_free(ports):
        pytest.skip("a demo port is in use")
    run_dir = tmp_path / "run"
    out_path = tmp_path / "local_stack.out"
    with out_path.open("wb") as sink:  # a file, not a pipe: the supervisor never blocks on a full pipe
        stack = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "scripts.local_stack", "--network", "mock", "--profile", "test", "--run-dir",
            str(run_dir), "--duration", "32", cwd=str(REPO), stdout=sink, stderr=asyncio.subprocess.STDOUT)
    try:
        gateway = f"http://127.0.0.1:{ports.gateway}"
        await _phones_online(gateway, 6, within_s=30)
        code, out = await _run("-m", "scripts.demo_renter", "--run-dir", str(run_dir), "--hold", "1", timeout_s=60)
        assert code == 0, out
        assert "ended: released" in out and "phone-signed receipts" in out
        code, out = await _run("-m", "scripts.demo_renter", "--run-dir", str(run_dir), "--mcp", "--hold", "1",
                               timeout_s=60)
        assert code == 0, out
        assert len(list((run_dir / "screenshots").glob("*.jpg"))) == 3
        async with httpx.AsyncClient(timeout=5) as client:
            status = (await client.get(f"http://127.0.0.1:{ports.validator(1)}/v1/status")).json()
        assert status["netuid"] == 2 and status["validator_hotkey"]
        await asyncio.wait_for(stack.wait(), 60)
    finally:
        if stack.returncode is None:
            stack.terminate()
            await asyncio.wait_for(stack.wait(), 30)
    text = out_path.read_text(errors="replace")
    assert stack.returncode == 0, text
    assert "fakechain stopped" in text and "gateway stopped" in text
    for name in ("gateway", "validator-1", "validator-2", "miner-1", "miner-2", "miner-3"):
        lines = (run_dir / "logs" / f"{name}.log").read_text().splitlines()
        records = [json.loads(line) for line in lines if line.startswith("{")]
        assert records, name
        assert not [r for r in records if str(r.get("level")).lower() in ("error", "critical")], name
