"""Hidden-job and probe failure attribution against the real gateway (lead decision E.3).

A host that is connected to the gateway but stays silent fails: the validator waits longer than the gateway, so the
gateway's own answer (a failed lease start, ``ACTION_TIMEOUT``) always comes first (NEW-2), and a silent relayed nonce
is a failed probe (NEW-1). A host that reconnects within the grace does not fail a job, and a gateway that stops in the
middle of one aborts it (PB-5).
"""

from __future__ import annotations

import asyncio
import dataclasses
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI

from spare.config import Network, Profile, Settings
from spare.gateway.leases import ACTION_WAIT_MARGIN_S
from spare.gateway.relay import MIN_NONCE_WAIT_S
from spare.protocol.common import WireModel
from spare.protocol.hub import ActionCommand, LeaseStart, SignNonce
from spare.protocol.leases import ACTION_TIMEOUT_MS, ActionType, EndReason
from spare.protocol.renter import LeaseClosed
from spare.protocol.status import ProbeOutcome
from spare.validator.chainwatch import MetagraphCache
from spare.validator.check_page import CheckPages, check_page_router
from spare.validator.gateway_client import GatewayClient
from spare.validator.hidden_jobs import HiddenJobRunner, HiddenJobSettings, JobTarget
from spare.validator.probe_server import ProbeHub
from spare.validator.probes import Prober, ProbeTarget, relay_wait_s
from spare.validator.store import HiddenJobRow, JobOutcome, ValidatorStore, VerdictRow
from tests.gateway.env import Env, phone, until
from tests.gateway.host import TestHost

from .helpers import serve

SHORT_DEFAULT_S = 2.0  # the validator client's default timeout here: shorter than every wait of the gateway below
TIMING = {"action_timeout_s": 1.0, "lease_reconnect_grace_s": 3.0}  # actions answered within 3 s, starts within 10 s


@dataclasses.dataclass
class Validator:
    runner: HiddenJobRunner
    gateway: GatewayClient

    async def job(self, host: TestHost) -> HiddenJobRow:
        """One hidden job on the host's only phone."""
        (pub,) = host.device_pubs
        spec = await host.phone(pub).spec()
        (offer,) = [o for o in await self.gateway.devices() if o.device_pub == pub]
        verdict = VerdictRow(device_pub=pub, attest_period=0, miner_hotkey=host.hotkey, ok=True, reasons=(),
                             shadow_reasons=(), device_id="11" * 32, identity_spki=b"", model=spec.model,
                             model_slug=spec.model_slug, android_release=spec.android_release, cert_serials=(),
                             revoked=False)
        row = await self.runner.run_job(JobTarget(offer, verdict))
        assert row is not None
        return row


async def _period() -> int:
    return 0


async def _nothing(*_args: Any, **_kwargs: Any) -> bool:
    return False


def _silence(host: TestHost, kind: type[WireModel]) -> list[WireModel]:
    """The host stays connected but never answers ``kind`` messages; returns the ones it ignored."""
    handle = host._handle  # noqa: SLF001
    ignored: list[WireModel] = []

    async def quiet(message: WireModel) -> None:
        if isinstance(message, kind):
            ignored.append(message)
            return
        await handle(message)

    host._handle = quiet  # type: ignore[method-assign]  # noqa: SLF001
    return ignored


@pytest.fixture
async def env(tmp_path: Path) -> AsyncIterator[Env]:
    environment = await Env.create(tmp_path, settings_kwargs={"timing": TIMING})
    try:
        yield environment
    finally:
        await environment.close()


@pytest.fixture
async def validator(env: Env, tmp_path: Path) -> AsyncIterator[Validator]:
    pages = CheckPages()
    app = FastAPI()
    app.include_router(check_page_router(pages))
    store = ValidatorStore(tmp_path / "validator.sqlite3")
    await store.open()
    gateway = GatewayClient(env.url, timeout_s=SHORT_DEFAULT_S)
    try:
        async with serve(app) as port:
            settings = dataclasses.replace(HiddenJobSettings.from_settings(env.settings),
                                           challenge_base_url=f"http://127.0.0.1:{port}/c")
            runner = HiddenJobRunner(store, gateway, settings=settings, pages=pages, api_key_file=None,
                                     current_attest_period=_period)
            assert await runner.ensure_account()
            yield Validator(runner, gateway)
    finally:
        await gateway.aclose()
        await store.close()


@pytest.mark.parametrize("profile", list(Profile))
def test_the_validator_waits_longer_than_the_gateway(profile: Profile) -> None:
    settings = Settings(network=Network.MOCK, profile=profile)
    timing = settings.timing
    jobs = HiddenJobSettings.from_settings(settings)
    assert jobs.provision_wait_s > timing.provision_timeout_s
    for action in ActionType:
        deadline_s = ACTION_TIMEOUT_MS.get(action, int(timing.action_timeout_s * 1000)) / 1000
        assert jobs.action_wait_s(action) > deadline_s + ACTION_WAIT_MARGIN_S
    assert jobs.release_wait_s > timing.end_receipt_timeout_s
    assert relay_wait_s(timing.probe_timeout_s) == max(MIN_NONCE_WAIT_S, 2 * timing.probe_timeout_s)


async def test_a_connected_host_that_stays_silent_fails_the_job(env: Env, validator: Validator) -> None:
    """NEW-2: the gateway gives up on a silent phone (a lease start after the provisioning timeout, an action after
    its deadline) before the validator gives up on the gateway, so both jobs fail instead of being dropped or
    aborted."""
    mute_start = await env.add_host(0, [phone(0, seed=31)])
    mute_actions = await env.add_host(1, [phone(1, seed=32)])
    await env.admitted(2)
    ignored = _silence(mute_start, LeaseStart)
    mute_actions.faults.ignore_actions = True
    started, acting = await asyncio.gather(validator.job(mute_start), validator.job(mute_actions))
    assert ignored
    assert (started.outcome, started.reason) == (JobOutcome.FAILED, "lease ended provisioning_failed")
    assert acting.outcome is JobOutcome.FAILED and acting.reason.endswith("timed out on the phone"), acting.reason


async def test_a_host_back_within_the_grace_passes_the_job(env: Env, validator: Validator) -> None:
    """PB-5: the phone's host drops during an action and is back within the grace. The gateway answers
    ``LEASE_NOT_ACTIVE`` meanwhile, and the job retries the action instead of failing."""
    host = await env.add_host(0, [phone(0, seed=33)])
    await env.admitted(1)
    handle = host._handle  # noqa: SLF001
    dropped = asyncio.Event()

    async def flaky(message: WireModel) -> None:
        if isinstance(message, ActionCommand) and not dropped.is_set():
            dropped.set()
            await host.drop()  # the action dies with the socket
            await asyncio.sleep(0.5)
            await host.connect()  # back within the 3 s grace: the gateway keeps the lease
            return
        await handle(message)

    host._handle = flaky  # type: ignore[method-assign]  # noqa: SLF001
    row = await validator.job(host)
    assert dropped.is_set()
    assert row.outcome is JobOutcome.PASSED, row.reason


async def test_a_gateway_stopped_during_an_action_aborts_the_job(env: Env, validator: Validator) -> None:
    """PB-5: a deploy stops the gateway while an action is on the phone. Its hub sockets close first, so the action
    is answered ``LEASE_NOT_ACTIVE``; the job then finds the gateway gone and is aborted, not failed."""
    host = await env.add_host(0, [phone(0, seed=34)])
    await env.admitted(1)
    handle = host._handle  # noqa: SLF001
    deploys: list[asyncio.Task[None]] = []

    async def slow(message: WireModel) -> None:
        if isinstance(message, ActionCommand) and not deploys:
            deploys.append(asyncio.create_task(env.stop_gateway()))
            await asyncio.sleep(1.0)
        await handle(message)

    host._handle = slow  # type: ignore[method-assign]  # noqa: SLF001
    row = await validator.job(host)
    await asyncio.gather(*deploys)
    assert deploys and row.outcome is JobOutcome.ABORTED, row.reason


async def test_a_lease_a_gateway_restart_left_open_is_released_once_it_is_back(env: Env, validator: Validator
                                                                                  ) -> None:
    """A job the gateway broke off (a deploy during an action) could not release its lease: it then held the phone,
    and billed the validator, until its expiry (up to 30 minutes; seen on a localnet restart). The runner now releases
    it again until the gateway answers."""
    host = await env.add_host(0, [phone(0, seed=36)])
    await env.admitted(1)
    handle = host._handle  # noqa: SLF001
    deploys: list[asyncio.Task[None]] = []

    async def slow(message: WireModel) -> None:
        if isinstance(message, ActionCommand) and not deploys:
            deploys.append(asyncio.create_task(env.stop_gateway()))
            await asyncio.sleep(1.0)
        await handle(message)

    host._handle = slow  # type: ignore[method-assign]  # noqa: SLF001
    row = await validator.job(host)
    await asyncio.gather(*deploys)
    assert row.outcome is JobOutcome.ABORTED and row.lease_closed is None, row.reason
    await env.start_gateway()
    welcome = await host.connect()  # back within the reconnect grace: the gateway keeps the lease
    assert row.lease_id in welcome.open_leases

    async def released() -> bool:
        state = await validator.gateway.get_lease(row.lease_id)
        return isinstance(state, LeaseClosed) and state.lease.end_reason is EndReason.RELEASED

    await until(released, within=10)


async def test_a_silent_host_behind_the_relay_fails_the_probe(env: Env, tmp_path: Path) -> None:
    """NEW-1: the relay waits two probe timeouts (at least 1 s) for the phone, then answers ``ACTION_TIMEOUT``. The
    validator waits longer, so a connected host that ignores the nonce is a ``TIMEOUT``, never an ``UNKNOWN``."""
    host = await env.add_host(0, [phone(0, seed=35)])
    await env.admitted(1)
    ignored = _silence(host, SignNonce)
    env.settings.gateway.validator_hotkeys.append(env.validator.hotkey_ss58)
    store = ValidatorStore(tmp_path / "probes.sqlite3")
    await store.open()
    gateway = GatewayClient(env.url, relay_signer=env.validator, gateway_hotkey=lambda: env.owner.hotkey_ss58)
    hub = ProbeHub(signer=env.validator, netuid=env.netuid, on_bundle=_nothing, on_announce=_nothing,
                   on_gone=_nothing, ping_s=5)
    prober = Prober(store, hub, gateway, MetagraphCache(env.chain, env.netuid), signer=env.validator,
                    timeout_s=env.settings.timing.probe_timeout_s, period_ms=env.settings.timing.ledger_period_ms,
                    current_attest_period=_period)
    try:
        (pub,) = host.device_pubs
        identity = env.gw.registry.get(pub).identity_spki_der
        assert identity is not None
        row = await prober.probe(ProbeTarget(pub, host.hotkey, identity))
        assert ignored  # the relay reached the host
        assert (row.outcome, row.path) == (ProbeOutcome.TIMEOUT.value, "relay")
    finally:
        await prober.aclose()
        await gateway.aclose()
        await store.close()
