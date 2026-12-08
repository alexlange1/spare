"""The multi-process demo: ``scripts/local_stack.py`` on the fake chain with the example renter (REST and MCP).

Slow (about 45 s): it starts the fake chain server, the gateway, two validators and three miners as separate
processes on the fixed demo ports, so it is skipped when one of those ports is taken.
"""

from __future__ import annotations

import asyncio
import json
import socket
import sys
import time
from pathlib import Path

import httpx
import pytest

from scripts.devnet import Ports, read_env_file, write_env_file
from scripts.local_stack import child_env, parse_args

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
    args = parse_args(["--profile", "test", "--run-dir", "x"])
    assert args.outage == 5.0 and args.run_dir.is_absolute()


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
