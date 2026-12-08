"""Process-level behaviour: startup refusals, the run loop with clean shutdown, the CLI, and store idempotency."""

from __future__ import annotations

import asyncio
import sqlite3
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr, ValidationError

from spare.attestation.simca import SimCA
from spare.chain.fake import FakeChain
from spare.config import FINNEY_GENESIS, TESTNET_GENESIS, Network, Settings, ValidatorConfig
from spare.protocol.status import ValidatorStatus
from spare.validator import loops
from spare.validator.hidden_jobs import HiddenJobRunner
from spare.validator.main import parse_args, run_validator, sim_root_from_args
from spare.validator.service import ServiceOptions, ValidatorService, ValidatorStartupError
from spare.validator.status_api import parse_listen
from spare.validator.store import ProbeRow, ValidatorStore, VerdictRow

from .helpers import SIM_CA, World, eventually, validator_service


class _PublicGenesisChain(FakeChain):
    def __init__(self, genesis: str) -> None:
        super().__init__()
        self._public = genesis

    async def genesis_hash(self) -> str:
        return self._public


@pytest.mark.parametrize("genesis", [FINNEY_GENESIS, "0x" + TESTNET_GENESIS])
async def test_a_dev_network_is_refused_on_a_public_chain(world: World, tmp_path: Path, genesis: str) -> None:
    """The mock label (fake burns, relaxed attestation rules, the sim trust root) is refused on Finney's or
    testnet's chain right after connecting, before anything is opened."""
    svc = validator_service(world, tmp_path / "v", chain=_PublicGenesisChain(genesis))
    with pytest.raises(ValidatorStartupError, match="dev network"):
        await svc.start()
    assert not (tmp_path / "v" / "validator.sqlite3").exists()


def test_sim_anchors_are_refused_off_dev_networks() -> None:
    with pytest.raises(ValidationError, match="simulation trust anchors"):
        Settings(network=Network.FINNEY, trust_anchors="sim")


async def test_sim_root_pin_and_check_page_come_from_the_settings(world: World, tmp_path: Path) -> None:
    """No CLI flag needed: the pin is ``Settings.sim_root_spki_sha256`` and hidden jobs open ``<public_url>/c``."""
    settings = world.settings.model_copy(update={"validator": ValidatorConfig(
        listen="127.0.0.1:0", public_url="http://127.0.0.1:18720")})
    svc = validator_service(replace(world, settings=settings), tmp_path / "v")
    assert svc.options.sim_root_spki_sha256 is None
    await svc.start()
    try:
        assert svc.config.anchors.includes_sim_root
        assert svc.config.anchors.label_for(SIM_CA.root_cert) is not None
        assert isinstance(svc.hidden_jobs, HiddenJobRunner)
        assert svc.hidden_jobs._settings.challenge_base_url == "http://127.0.0.1:18720/c"
    finally:
        await svc.close()
    unpinned = world.settings.model_copy(update={"sim_root_spki_sha256": None})
    with pytest.raises(ValidatorStartupError, match="SPKI"):
        await validator_service(replace(world, settings=unpinned), tmp_path / "u").start()


async def test_metrics_are_loopback_only_or_need_the_configured_token(world: World, tmp_path: Path) -> None:
    """G.1: /metrics answers loopback clients only, or with ``ValidatorConfig.metrics_token``
    (SPARE_VALIDATOR__METRICS_TOKEN) every client that sends it."""

    async def get(svc: ValidatorService, path: str, client: str, token: str | None = None) -> int:
        transport = httpx.ASGITransport(app=svc.app, client=(client, 4000))
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        async with httpx.AsyncClient(transport=transport, base_url="http://validator") as http:
            return (await http.get(path, headers=headers)).status_code

    svc = validator_service(world, tmp_path / "open")
    await svc.start()
    try:
        assert await get(svc, "/metrics", "127.0.0.1") == 200
        assert await get(svc, "/metrics", "203.0.113.9") == 403
    finally:
        await svc.close()
    tokened = world.settings.validator.model_copy(update={"metrics_token": SecretStr("validator-metrics")})
    svc = validator_service(replace(world, settings=world.settings.model_copy(update={"validator": tokened})),
                            tmp_path / "v")
    await svc.start()
    try:
        for client in ("127.0.0.1", "203.0.113.9"):
            assert await get(svc, "/metrics", client) == 401
            assert await get(svc, "/metrics", client, "validator-metrics") == 200
    finally:
        await svc.close()


async def test_run_loop_serves_advertises_and_stops_cleanly(world: World, tmp_path: Path) -> None:
    stop = asyncio.Event()
    options = ServiceOptions(chain=world.chain, signer=world.validator, sim_root_spki_sha256=SIM_CA.root_spki_sha256,
                             gateway_transport=httpx.ASGITransport(app=world.gateway.app),
                             state_dir=tmp_path / "v", serve_http=True, clock_ms=world.clock)
    task = asyncio.create_task(run_validator(world.settings, options, stop))
    try:
        async def advertised() -> bool:
            neuron = (await world.chain.metagraph(world.netuid)).by_hotkey(world.validator.hotkey_ss58)
            return neuron is not None and neuron.axon == "127.0.0.1:18720"

        for _ in range(200):
            if await advertised():
                break
            await asyncio.sleep(0.02)
        assert await advertised()
        await asyncio.sleep(0.5)  # let every loop run at least once
    finally:
        stop.set()
        await asyncio.wait_for(task, timeout=10)
    store = ValidatorStore(tmp_path / "v" / "validator.sqlite3")
    await store.open()
    try:
        assert await store.chain_cursor() is not None
    finally:
        await store.close()


async def test_a_crashing_loop_is_restarted_and_shows_in_readiness(world: World, tmp_path: Path,
                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    """ROB-13: an error no loop expected (a locked database, an event layout a runtime upgrade changed) neither ends
    the validator nor its loop: the chain scan retries the step, any other loop is restarted, and readiness reports
    the loop while it waits for its restart."""
    monkeypatch.setattr(loops, "RESTART_MIN_S", 0.3)
    svc = validator_service(world, tmp_path / "v")
    await svc.start()
    crashes = 0
    run_jobs = svc.hidden_jobs.run

    async def locked(stop: asyncio.Event) -> None:
        nonlocal crashes
        crashes += 1
        if crashes == 1:
            raise sqlite3.OperationalError("database is locked")
        await run_jobs(stop)

    scans = 0
    scan_once = svc.watcher.scan_once

    async def new_layout() -> int:
        nonlocal scans
        scans += 1
        if scans == 1:
            raise KeyError("amount")
        return await scan_once()

    monkeypatch.setattr(svc.hidden_jobs, "run", locked)
    monkeypatch.setattr(svc.watcher, "scan_once", new_layout)
    stop = asyncio.Event()
    task = asyncio.create_task(svc.run(stop))
    try:
        async def down() -> bool:
            return svc.loops is not None and "hidden-jobs" in svc.loops.down

        await eventually(down)
        assert not (await svc.ready())["loops"]

        async def recovered() -> bool:
            return crashes == 2 and scans >= 2 and not await down()

        await eventually(recovered)
        assert (await svc.ready())["loops"] and not task.done()
    finally:
        stop.set()
        try:
            await asyncio.wait_for(task, 10)
        finally:
            await svc.close()


async def test_the_public_status_reads_no_chain_state(world: World, tmp_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    """ROB-11: ``GET /v1/status`` is public; it reports the block the chain scan saw instead of reading the head, and
    one document serves every request for a moment."""
    svc = validator_service(world, tmp_path / "v")
    await svc.start()
    try:
        await world.chain.mine(5)
        await svc.watcher.scan_to_head()
        reads = 0
        head = world.chain.current_block

        async def counted() -> int:
            nonlocal reads
            reads += 1
            return await head()

        monkeypatch.setattr(world.chain, "current_block", counted)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=svc.app), base_url="http://v") as client:
            documents = [(await client.get("/v1/status")).json() for _ in range(50)]
        assert reads == 0
        assert documents[0]["block"] == svc.watcher.last_finalized and documents[0]["chain_cursor"] > 0
        assert all(d == documents[0] for d in documents)
    finally:
        await svc.close()


async def test_concurrent_status_requests_share_one_document(world: World, tmp_path: Path,
                                                             monkeypatch: pytest.MonkeyPatch) -> None:
    """SEC2-3: requests that arrive together while the cached document is stale wait for one document instead of
    each building their own."""
    svc = validator_service(world, tmp_path / "v")
    await svc.start()
    try:
        made = 0
        build = svc.runner.status

        async def counted() -> ValidatorStatus:
            nonlocal made
            made += 1
            await asyncio.sleep(0.05)  # store reads take a while
            return await build()

        monkeypatch.setattr(svc.runner, "status", counted)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=svc.app), base_url="http://v") as client:
            responses = await asyncio.gather(*(client.get("/v1/status") for _ in range(200)))
        assert {r.status_code for r in responses} == {200} and made == 1
    finally:
        await svc.close()


def test_cli_arguments(tmp_path: Path) -> None:
    args = parse_args(["--sim-root-spki", "AB" * 32, "--text-logs"])
    assert sim_root_from_args(args) == "ab" * 32 and args.text_logs
    ca_dir = tmp_path / "simca"
    ca = SimCA.load_or_create(ca_dir)
    assert sim_root_from_args(parse_args(["--sim-ca-dir", str(ca_dir)])) == ca.root_spki_sha256
    assert sim_root_from_args(parse_args([])) is None
    assert parse_listen("127.0.0.1:8720") == ("127.0.0.1", 8720)
    assert parse_listen("[::1]:9") == ("::1", 9)
    with pytest.raises(ValueError, match="host:port"):
        parse_listen("nowhere")


async def test_store_upserts_are_idempotent(tmp_path: Path) -> None:
    store = ValidatorStore(tmp_path / "s.sqlite3")
    await store.open()
    try:
        ok = VerdictRow("aa" * 32, 3, "hk", True, (), (), "id", b"k", "Pixel", "pixel", "16", ("1",), False)
        await store.put_verdict(ok, 1)
        await store.put_verdict(replace(ok, ok=False, reasons=("challenge",), device_id=None), 2)
        (row,) = await store.verdicts()
        assert row.ok and row.device_id == "id"
        probe = ProbeRow("bb" * 32, "aa" * 32, "hk", "ok", "link", 7, 1)
        await store.put_probe(probe)
        await store.put_probe(replace(probe, outcome="timeout"))
        assert [p.outcome for p in await store.probes(0, 10)] == ["ok"]
        await store.put_weight_set(end_block=5, window=(1, 2), weights={1: 1.0}, success=True, message="ok",
                                   tx_block=6, now_ms=1)
        await store.put_weight_set(end_block=5, window=(1, 2), weights={1: 1.0}, success=False, message="again",
                                   tx_block=None, now_ms=2)
        ((end, _, _, weights, success, _, tx_block),) = await store.weight_sets()
        assert (end, weights, success, tx_block) == (5, {1: 1.0}, True, 6)
        assert await store.last_successful_weight_block() == 6
        assert await store.put_fraud("k", "r", 1, "d", 1) and not await store.put_fraud("k", "r", 1, "d", 2)
    finally:
        await store.close()
