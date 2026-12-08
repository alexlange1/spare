"""The real miner host against the real gateway: what reaches the bill when the gateway dies mid-message, when one
tick fails, when the host restarts during a lease, and when a phone takes longer to start a session than the gateway
waits for it.

Only dev URIs on an in-memory chain; the gateway runs on a random localhost port (``tests.gateway.env``).
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import os
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from PIL import Image

from spare.config import Network
from spare.miner.host import HostOptions, MinerHost
from spare.miner.metrics import MinerMetrics
from spare.phones.imaging import encode_jpeg
from spare.phones.sim import SimPhone, build_sim_phones
from spare.phones.transport import PhoneError
from spare.protocol.common import b64d, b64e
from spare.protocol.devices import HostInfo
from spare.protocol.hub import MAX_HOST_MESSAGE_BYTES, ReceiptPush
from spare.protocol.leases import Action, ActionResult, EndReason, ScreenshotAction
from spare.protocol.ledger import AvailableEntry
from spare.protocol.receipts import Receipt, ReceiptKind
from spare.protocol.renter import LeaseClosed
from tests.gateway.env import CA, Env, phone, until


class FaultyPhone:
    """A SimPhone with scripted faults: the ``fail_tick``-th tick fails before it reaches the phone, the
    ``lose_tick``-th tick's answer is lost after the phone signed it, and session starts take ``start_delay_s``."""

    def __init__(self, inner: SimPhone) -> None:
        self.inner = inner
        self.ticks = 0
        self.fail_tick: int | None = None
        self.lose_tick: int | None = None
        self.start_delay_s = 0.0
        self.noise_screen: tuple[int, int] | None = None  # screenshots show random noise on a screen this size

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    async def tick(self, lease_id: str, seq: int) -> Receipt:
        self.ticks += 1
        if self.ticks == self.fail_tick:
            raise PhoneError("the agent connection dropped")
        receipt = await self.inner.tick(lease_id, seq)
        if self.ticks == self.lose_tick:
            raise TimeoutError("the answer was lost after the phone signed")
        return receipt

    async def start_session(self, lease_id: str, gateway_nonce: str, miner_hotkey: str) -> Receipt:
        await asyncio.sleep(self.start_delay_s)
        return await self.inner.start_session(lease_id, gateway_nonce, miner_hotkey)

    async def perform(self, action: Action, timeout_s: float | None = None) -> ActionResult:
        if self.noise_screen is None or not isinstance(action, ScreenshotAction):
            return await self.inner.perform(action, timeout_s)
        width, height = self.noise_screen  # a page of noise: about one byte per pixel at quality 95
        noise = Image.frombytes("RGB", (width, height), os.urandom(width * height * 3))
        jpeg = encode_jpeg(noise, max_size=action.max_size, quality=action.quality)
        return ActionResult(ok=True, action=action.action, latency_ms=1, screenshot=jpeg.meta(),
                            image_jpeg_b64=b64e(jpeg.data))


@pytest.fixture
async def env(tmp_path: Path) -> AsyncIterator[Env]:
    environment = await Env.create(tmp_path)
    try:
        yield environment
    finally:
        await environment.close()


@pytest.fixture
async def host(env: Env, tmp_path: Path) -> AsyncIterator[tuple[MinerHost, FaultyPhone]]:
    faulty = FaultyPhone(build_sim_phones([phone(0)], None, ca=CA)[0])
    options = HostOptions(
        signer=env.miners[0], network=Network.MOCK, netuid=env.netuid, timing=env.settings.timing,
        gateway_url=env.url, host=HostInfo(country="DE", network="wifi"), state_dir=tmp_path / "miner",
        gateway_hotkey=env.owner.hotkey_ss58, discover_validators=False, backoff_base_s=0.05, backoff_cap_s=0.3,
        health_interval_s=0.1)
    miner = MinerHost(options, env.chain, [faulty], metrics=MinerMetrics())  # type: ignore[list-item]
    await miner.start()
    try:
        await env.admitted(1, within=15)
        yield miner, faulty
    finally:
        await miner.stop()


def assert_billed_in_full(closed: LeaseClosed) -> None:
    """Contiguous receipts up to an END receipt, and nearly all the time the lease ran billed."""
    assert closed.leaf is not None
    seqs = [r.body.seq for r in closed.receipts]
    assert seqs == list(range(len(seqs))) and closed.receipts[-1].body.kind is ReceiptKind.END, seqs
    assert closed.lease.started_ms is not None and closed.lease.ended_ms is not None
    assert closed.leaf.billed_ms >= 0.8 * (closed.lease.ended_ms - closed.lease.started_ms)


async def rent(env: Env, *, minutes: int = 1) -> tuple[Any, str]:
    _key, client = await env.renter()
    lease = (await client.post("/v1/leases", json={"max_minutes": minutes})).json()
    assert lease["status"] == "active", lease
    return client, lease["lease_id"]


async def test_a_screenshot_too_large_for_the_hub_is_shrunk_and_the_socket_stays_up(
        env: Env, host: tuple[MinerHost, FaultyPhone]) -> None:
    """The gateway takes hub messages of at most MAX_HOST_MESSAGE_BYTES (4 MiB; its WebSocket limit is 64 KiB more),
    while a renter may ask for a screenshot of up to 4096 px at quality 95: a phone showing noise answers with about
    5 MiB of base64. The host encodes it again to fit, so the renter gets its screenshot and the host's socket, with
    every phone and lease on it, stays up. Before, the gateway closed the socket (1009)."""
    miner, faulty = host
    faulty.noise_screen = (1200, 2800)
    client, lid = await rent(env)
    hotkey = env.miners[0].hotkey_ss58
    socket_before = env.gw.hub.connection(hotkey)
    response = await client.post(f"/v1/leases/{lid}/actions",
                                 json={"action": "screenshot", "max_size": 4096, "quality": 95})
    assert response.status_code == 200, response.text
    result = ActionResult.model_validate(response.json())
    assert result.ok and result.screenshot is not None and result.image_jpeg_b64 is not None, result
    with Image.open(io.BytesIO(b64d(result.image_jpeg_b64))) as image:
        assert image.size == (result.screenshot.width, result.screenshot.height)
    assert (result.screenshot.screen_width, result.screenshot.screen_height) == (1200, 2800)
    assert 4 * (len(b64d(result.image_jpeg_b64)) + 2) // 3 < MAX_HOST_MESSAGE_BYTES
    assert env.gw.hub.connection(hotkey) is socket_before  # never dropped
    closed = LeaseClosed.model_validate((await client.delete(f"/v1/leases/{lid}")).json())
    assert closed.lease.end_reason is EndReason.RELEASED


async def test_a_receipt_the_gateway_did_not_store_is_delivered_again(env: Env, host: tuple[MinerHost, FaultyPhone]
                                                                      ) -> None:
    """PB-8, ROB-9: the gateway dies while it is still handling a receipt (it has the frame, not the row). The host
    still holds the receipt, delivers it after reconnecting, and the lease is billed in full."""
    miner, _ = host
    client, lid = await rent(env)
    leases = env.gw.leases
    original = leases.on_receipt
    seen: dict[str, bool] = {}

    async def dies_while_storing(conn: Any, message: ReceiptPush) -> None:
        if message.lease_id == lid and message.receipt.body.seq == 3 and not seen:
            await asyncio.sleep(1.0)
            seen["kept"] = any(e.lease_id == lid and e.seq == 3 for e in await miner.store.pending(limit=1000))
            raise RuntimeError("the gateway dies before it stores the receipt")
        await original(conn, message)

    leases.on_receipt = dies_while_storing  # type: ignore[method-assign]
    await until(lambda: "kept" in seen, within=15)
    leases.on_receipt = original  # type: ignore[method-assign]
    assert seen["kept"]  # the gateway had the frame long ago, but never acknowledged it
    await asyncio.sleep(2.0)
    closed = LeaseClosed.model_validate((await client.delete(f"/v1/leases/{lid}")).json())
    assert_billed_in_full(closed)


async def test_a_gateway_deploy_during_provisioning_costs_the_phone_nothing(env: Env,
                                                                           host: tuple[MinerHost, FaultyPhone]) -> None:
    """economics NEW-1, PROT2-2 (J.4): a graceful gateway stop (SIGTERM: uvicorn closes the hub sockets before the
    lifespan shutdown runs) while the phone is starting a session ends that lease gateway_shutdown, which is not the
    phone's failure: after the restart its period entry counts neither a lease nor a failure."""
    _, faulty = host
    faulty.start_delay_s = 3.0
    key, client = await env.renter()
    creating = asyncio.create_task(client.post("/v1/leases", json={"max_minutes": 1}))
    await until(lambda: bool(env.gw.leases._live))  # noqa: SLF001 - allocated, the phone is starting the session
    (lease_id,) = env.gw.leases._live  # noqa: SLF001
    await env.stop_gateway()
    with contextlib.suppress(httpx.HTTPError):
        await creating
    await env.start_gateway()
    async with env.gw.db.read() as tx:
        rec = await tx.lease(lease_id)
    assert rec is not None and (rec.status, rec.end_reason) == ("failed", "gateway_shutdown")
    assert rec.ended_ms is not None
    period_ms = env.gw.ledger.period_ms
    period = rec.ended_ms // period_ms
    await until(lambda: env.gw.ledger.min_open_ms() > period * period_ms, within=8)
    entries = (await env.client(key).get(f"/v1/ledger/periods/{period}/available")).json()
    pub = faulty.inner.agent.device_pub
    assert [(e.leases, e.failures) for e in map(AvailableEntry.parse, entries) if e.device_pub == pub] in ([], [(0, 0)])


@pytest.mark.parametrize("fault", ["before_the_phone", "answer_lost"])
async def test_one_bad_tick_costs_no_billing(env: Env, host: tuple[MinerHost, FaultyPhone], fault: str) -> None:
    """PB-2, ROB-8: one tick fails (an adb or agent hiccup), before or after the phone signed it. The tick is retried
    at once with the same seq, so the receipts stay contiguous and in time, and the whole lease is billed."""
    _, faulty = host
    if fault == "before_the_phone":
        faulty.fail_tick = 2
    else:
        faulty.lose_tick = 2
    client, lid = await rent(env)
    await asyncio.sleep(4.0)
    closed = LeaseClosed.model_validate((await client.delete(f"/v1/leases/{lid}")).json())
    assert faulty.ticks > 3
    assert_billed_in_full(closed)


class HangingPhone(FaultyPhone):
    """A FaultyPhone whose tick, once ``hang_next`` is set, never returns after the phone signed it: the host dies
    before it stores the receipt."""

    def __init__(self, inner: SimPhone) -> None:
        super().__init__(inner)
        self.hang_next = False
        self.hung = asyncio.Event()

    async def tick(self, lease_id: str, seq: int) -> Receipt:
        receipt = await super().tick(lease_id, seq)
        if self.hang_next:
            self.hang_next = False
            self.hung.set()
            await asyncio.Event().wait()
        return receipt


RESTART_INTERVAL_S = 1.0


@pytest.mark.parametrize("restart", ["mid_interval", "after_an_unstored_tick"])
async def test_a_host_restart_that_adopts_the_session_keeps_the_receipts_in_time(tmp_path: Path, restart: str
                                                                                 ) -> None:
    """INC-PB-2: the host restarts within the reconnect grace and adopts the session still open on the phone. Its
    ticks follow the last receipt before the restart, not the restart: a restart 0.8 intervals after a tick, and
    one after the phone signed a tick the host never stored (the phone sends it again, and the next one follows it
    in time). The receipts stay contiguous, the lease is billed in full and its phone books no failure."""
    env = await Env.create(tmp_path, settings_kwargs={"timing": {"receipt_interval_s": RESTART_INTERVAL_S,
                                                                 "lease_reconnect_grace_s": 4.0}})
    phone_ = HangingPhone(build_sim_phones([phone(0)], None, ca=CA)[0])
    options = HostOptions(
        signer=env.miners[0], network=Network.MOCK, netuid=env.netuid, timing=env.settings.timing,
        gateway_url=env.url, host=HostInfo(country="DE", network="wifi"), state_dir=tmp_path / "miner",
        gateway_hotkey=env.owner.hotkey_ss58, discover_validators=False, backoff_base_s=0.05, backoff_cap_s=0.3,
        health_interval_s=0.1)
    miner = MinerHost(options, env.chain, [phone_], metrics=MinerMetrics())  # type: ignore[list-item]
    await miner.start()
    try:
        await env.admitted(1, within=15)
        client, lid = await rent(env, minutes=5)
        live = env.gw.leases._live[lid]
        await until(lambda: len(live.receipts) >= 3, within=10)
        if restart == "mid_interval":
            count = len(live.receipts)
            await until(lambda: len(live.receipts) > count, within=5)  # a tick was just accepted
            await asyncio.sleep(0.8 * RESTART_INTERVAL_S)
        else:
            phone_.hang_next = True
            await asyncio.wait_for(phone_.hung.wait(), 3 * RESTART_INTERVAL_S)
        await miner.stop()  # the phone keeps its session, the store the lease
        await asyncio.sleep(0.1)
        miner = MinerHost(options, env.chain, [phone_], metrics=MinerMetrics())  # type: ignore[list-item]
        await miner.start()
        assert [v.lease_id for v in miner.sessions.views()] == [lid]
        restarted_ms = time.time_ns() // 1_000_000
        await asyncio.sleep(4 * RESTART_INTERVAL_S)
        closed = LeaseClosed.model_validate((await client.delete(f"/v1/leases/{lid}")).json())
        assert closed.lease.end_reason is EndReason.RELEASED, closed.lease
        assert closed.lease.ended_ms is not None and closed.lease.ended_ms - restarted_ms >= 3_000
        assert_billed_in_full(closed)
        entry = await available_entry(env, closed)
        assert entry.leases == 1 and entry.failures == 0, entry
    finally:
        await miner.stop()
        await env.close()


async def available_entry(env: Env, closed: LeaseClosed) -> AvailableEntry:
    """The available-set entry of the lease's phone in the period the lease ended in (once that period closed)."""
    assert closed.leaf is not None
    period = closed.leaf.period

    async def closed_set() -> list[str] | None:
        async with env.gw.db.read() as tx:
            return await tx.available_set(period)

    entries = await until(closed_set, within=10)
    return next(e for e in map(AvailableEntry.parse, entries) if e.device_pub == closed.leaf.device_pub)


async def test_a_start_slower_than_the_gateway_waits_leaves_the_phone_free(env: Env,
                                                                         host: tuple[MinerHost, FaultyPhone]) -> None:
    """PB-3: the phone takes longer to start the session than the gateway waits. The host gives up first (its start
    deadline is below the gateway's provisioning timeout), so no orphan session keeps the phone leased and unbilled:
    it is rented again right away."""
    miner, faulty = host
    provision_s = env.gw.leases.provision_timeout_ms / 1000
    faulty.start_delay_s = provision_s + 1.5
    _key, client = await env.renter()
    asked = time.monotonic()
    failed = (await client.post("/v1/leases", json={"max_minutes": 1})).json()
    assert failed["status"] == "failed" and failed["end_reason"] == "provisioning_failed"
    assert time.monotonic() - asked < provision_s - 1  # the host's LeaseFailed came before the gateway gave up
    await asyncio.sleep(2.0)  # past the moment the phone would have finished starting the session
    assert miner.sessions.views() == [] and faulty.inner.agent.open_lease_id is None
    faulty.start_delay_s = 0.0
    again = (await client.post("/v1/leases", json={"max_minutes": 1})).json()
    assert again["status"] == "active", again
    await client.delete(f"/v1/leases/{again['lease_id']}")
