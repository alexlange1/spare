"""The probe link (``WS /v1/probe``) and liveness probes through each path, including UNKNOWN."""

from __future__ import annotations

import asyncio
import json
import time
import tracemalloc
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
import websockets
from fastapi import Depends, FastAPI
from fastapi.responses import StreamingResponse

from spare.chain.keys import dev_bundle
from spare.config import SimPhoneSpec
from spare.crypto import sr25519
from spare.net.btauth import NONCE_HEADER, btauth_dependency, websocket_headers
from spare.protocol.attest import NonceRequest, NonceResponse
from spare.protocol.common import b64e
from spare.protocol.devices import DeviceAnnouncement, ScreenInfo
from spare.protocol.hub import (
    MAX_DEVICES_PER_HOST,
    PROBE_PATH,
    PUBLIC_NONCE_PATH,
    DeviceGone,
    DeviceUpdate,
    ProbeWelcome,
    probe_welcome_preimage,
)
from spare.protocol.renter import ErrorCode
from spare.protocol.status import ProbeOutcome
from spare.validator import probes
from spare.validator.chainwatch import MetagraphCache
from spare.validator.hidden_jobs import JobTarget
from spare.validator.probe_server import LINK_CLOSED, NonceAnswer
from spare.validator.probes import ProbeTarget, active_devices, public_wait_s
from spare.validator.service import ValidatorService

from .helpers import (
    MOCK,
    Miner,
    ProbeHost,
    World,
    announcement,
    build_world,
    device_pub_of,
    eventually,
    make_bundle,
    serve,
    validator_service,
)


@pytest.fixture
async def url(service: ValidatorService) -> AsyncIterator[str]:
    async with serve(service.app) as port:
        yield f"ws://127.0.0.1:{port}{PROBE_PATH}"


async def _connected(world: World, service: ValidatorService, url: str, miner: Miner, *,
                     mode: str = "sign") -> ProbeHost:
    host = ProbeHost(url, miner, service.hotkey, mode=mode)
    miner.host = host
    await host.connect()
    await eventually(lambda: _has_all(service, world, miner))
    return host


async def _has_all(service: ValidatorService, world: World, miner: Miner) -> bool:
    from .helpers import device_pub_of

    return all([service.hub.has_device(await device_pub_of(miner, p)) for p in miner.phones])


async def _target(service: ValidatorService, world: World, miner: Miner, period: int) -> ProbeTarget:
    bundle = await make_bundle(world, miner, miner.phones[0], period)
    if miner.host is not None and not miner.host.closed:
        await miner.host.push(bundle)
        await eventually(lambda: _stored(service, bundle))
    else:
        from .helpers import announcement

        await service.bundles.submit(bundle, await announcement(miner, miner.phones[0]), "relay")
    await service.bundles.verify_pending()
    (target,) = [t for t in await service.prober.targets() if t.device_pub == bundle.device_pub]
    return target


async def _stored(service: ValidatorService, bundle) -> bool:  # noqa: ANN001
    return await service.store.bundle_json(bundle.device_pub, bundle.attest_period, bundle.miner_hotkey) is not None


async def test_link_admits_bundles_and_answers_nonces(world: World, service: ValidatorService, url: str) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=1)])
    host = await _connected(world, service, url, miner)
    assert host.welcome is not None and host.welcome.validator_hotkey == service.hotkey
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    target = await _target(service, world, miner, period)
    row = await service.prober.probe(target)
    assert (row.outcome, row.path) == (ProbeOutcome.OK.value, "link")
    assert host.sign_requests == 1
    stored = await service.store.probes(0, 10**9)
    assert [p.nonce for p in stored] == [row.nonce]


async def test_the_welcome_proves_the_validator_for_this_connection(world: World, service: ValidatorService,
                                                                    url: str) -> None:
    """SEC-11: axons are plain ws://, so the validator signs the miner hotkey, the btauth nonce of this very upgrade
    request and its clock with its hotkey; hosts check that before they send phones or serial-bearing bundles."""
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=5)])
    headers = websocket_headers(miner.keys, url, receiver_ss58=service.hotkey)
    async with websockets.connect(url, additional_headers=headers) as ws:
        welcome = ProbeWelcome.model_validate_json(await ws.recv())
    nonce, at = headers[NONCE_HEADER], welcome.server_time_ms
    assert welcome.validator_hotkey == service.hotkey
    assert sr25519.verify(service.hotkey, probe_welcome_preimage(miner.hotkey, nonce, at), welcome.signature)
    replayed = probe_welcome_preimage(miner.hotkey, str(int(nonce) + 1), at)  # another connection's nonce
    assert not sr25519.verify(service.hotkey, replayed, welcome.signature)


async def test_bad_signature_and_timeout_on_the_link(world: World, service: ValidatorService, url: str) -> None:
    garbage = await world.add_miner(1, [SimPhoneSpec(index=0, seed=2)])
    silent = await world.add_miner(2, [SimPhoneSpec(index=0, seed=3)])
    await _connected(world, service, url, garbage, mode="garbage")
    await _connected(world, service, url, silent, mode="silent")
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    world.gateway.relay_up = False
    bad = await service.prober.probe(await _target(service, world, garbage, period))
    assert (bad.outcome, bad.path) == (ProbeOutcome.BAD_SIG.value, "link")
    late = await service.prober.probe(await _target(service, world, silent, period))
    assert (late.outcome, late.path) == (ProbeOutcome.TIMEOUT.value, "link")


async def test_relay_answers_when_the_link_is_down(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=4)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    target = await _target(service, world, miner, period)
    row = await service.prober.probe(target)
    assert (row.outcome, row.path) == (ProbeOutcome.OK.value, "relay")


async def test_dropped_nonce_through_the_relay_is_a_timeout(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=5, nonce_drop_rate=1.0)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    row = await service.prober.probe(await _target(service, world, miner, period))
    assert (row.outcome, row.path) == (ProbeOutcome.TIMEOUT.value, "relay")


async def test_relay_refusal_fails_the_probe_and_a_lost_phone_is_unknown(world: World,
                                                                         service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=9)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    target = await _target(service, world, miner, period)
    world.gateway.relay_answer = ErrorCode.DEVICE_REFUSED  # the phone was reached but did not sign
    refused = await service.prober.probe(target)
    assert (refused.outcome, refused.path) == (ProbeOutcome.TIMEOUT.value, "relay")
    world.gateway.relay_answer = ErrorCode.DEVICE_LOST  # its host is not on the gateway hub
    lost = await service.prober.probe(target)
    assert (lost.outcome, lost.path) == (ProbeOutcome.UNKNOWN.value, "none")
    world.gateway.relay_answer = None
    assert (await service.prober.probe(target)).outcome == ProbeOutcome.OK.value


async def test_a_relay_that_does_not_answer_is_unknown(world: World, service: ValidatorService) -> None:
    """NEW-1: the validator waits for the relay's own answer (its wait plus a margin); only a relay that gives none
    at all leaves the probe unreachable, which never counts against the miner."""
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=10)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    world.gateway.relay_delay_s = 30.0
    row = await service.prober.probe(await _target(service, world, miner, period))
    assert (row.outcome, row.path) == (ProbeOutcome.UNKNOWN.value, "none")


async def test_no_path_is_unknown(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=6)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    world.gateway.relay_up = False
    row = await service.prober.probe(await _target(service, world, miner, period))
    assert (row.outcome, row.path) == (ProbeOutcome.UNKNOWN.value, "none")


async def test_public_endpoint_from_the_axon(world: World, service: ValidatorService) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=7)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    world.gateway.relay_up = False
    app = FastAPI()
    caller = btauth_dependency(miner.hotkey)
    calls: list[str] = []

    @app.post(PUBLIC_NONCE_PATH)
    async def nonce(body: NonceRequest, who: str = Depends(caller)) -> dict[str, str]:
        calls.append(who)
        signature = await miner.phones[0].sign_nonce(body.nonce, body.validator_hotkey)
        return NonceResponse(device_pub=body.device_pub, nonce=body.nonce, signature=b64e(signature)).model_dump()

    async with serve(app) as port:
        result = await world.chain.serve_endpoint(world.netuid, "127.0.0.1", port, miner.keys)
        assert result.success
        await service.metagraph.get(force=True)
        row = await service.prober.probe(await _target(service, world, miner, period))
    assert (row.outcome, row.path) == (ProbeOutcome.OK.value, "public")
    assert calls == [service.hotkey]


async def test_probe_all_covers_every_active_device(world: World, service: ValidatorService, url: str) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=8), SimPhoneSpec(index=1, seed=9)])
    await _connected(world, service, url, miner)
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    for phone in miner.phones:
        bundle = await make_bundle(world, miner, phone, period)
        assert miner.host is not None
        await miner.host.push(bundle)
        await eventually(lambda b=bundle: _stored(service, b))
    await service.bundles.verify_pending()
    rows = await service.prober.probe_all()
    assert sorted(r.outcome for r in rows) == [ProbeOutcome.OK.value] * 2


async def test_unregistered_hotkey_is_refused(world: World, service: ValidatorService, url: str) -> None:
    stranger = dev_bundle("//Spare/Stranger/Cold", "//Spare/Stranger", MOCK)
    headers = websocket_headers(stranger, url, receiver_ss58=service.hotkey)
    with pytest.raises(websockets.InvalidStatus) as info:
        async with websockets.connect(url, additional_headers=headers):
            pass
    assert info.value.response.status_code == 403


def _count_metagraph_reads(world: World, monkeypatch: pytest.MonkeyPatch, *, delay_s: float = 0.0) -> list[int]:
    reads = [0]
    original = world.chain.metagraph

    async def counted(*args: Any, **kwargs: Any) -> Any:
        reads[0] += 1
        await asyncio.sleep(delay_s)  # a real node answers after a while; the fake one at once
        return await original(*args, **kwargs)

    monkeypatch.setattr(world.chain, "metagraph", counted)
    return reads


async def test_a_flood_of_unregistered_upgrades_reads_the_metagraph_once(
        world: World, service: ValidatorService, url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """SEC-5 / ROB-11: anyone can sign an upgrade with a fresh key; the misses must not drive chain reads."""
    await service.metagraph.get(force=True)
    reads = _count_metagraph_reads(world, monkeypatch)
    stranger = dev_bundle("//Spare/Stranger/Cold", "//Spare/Stranger", MOCK)

    async def upgrade() -> int:
        headers = websocket_headers(stranger, url, receiver_ss58=service.hotkey)
        try:
            async with websockets.connect(url, additional_headers=headers):
                return 101
        except websockets.InvalidStatus as exc:
            return exc.response.status_code

    assert set(await asyncio.gather(*(upgrade() for _ in range(40)))) == {403}
    assert reads[0] <= 1


async def test_registration_misses_refresh_at_most_once_per_interval(world: World,
                                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    strangers = [dev_bundle(f"//Spare/Stranger/{i}", None, MOCK).coldkey_ss58 for i in range(200)]
    late = dev_bundle("//Spare/Miner/7/Cold", "//Spare/Miner/7", MOCK).hotkey_ss58
    cache = MetagraphCache(world.chain, world.netuid, min_miss_refresh_s=1.0)
    await cache.get()
    reads = _count_metagraph_reads(world, monkeypatch)
    assert not any([await cache.is_registered(hotkey) for hotkey in strangers])
    assert reads[0] == 0  # the cached copy was read just now: no refresh for a miss yet
    await asyncio.sleep(1.05)
    assert not any(await asyncio.gather(*(cache.is_registered(hotkey) for hotkey in strangers[:20])))
    assert reads[0] == 1  # the first miss after the interval refreshes, the others use that copy
    assert (await world.add_miner(7, [])).hotkey == late  # registers now
    assert not await cache.is_registered(late)  # within the interval: the copy stays
    await asyncio.sleep(1.05)
    assert await cache.is_registered(late)  # accepted once the interval passed
    assert reads[0] == 2


async def test_overlapping_refreshes_share_one_read(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    """Refreshes asked for while one is under way (a slow node) take its result instead of queueing more reads."""
    cache = MetagraphCache(world.chain, world.netuid)
    reads = _count_metagraph_reads(world, monkeypatch, delay_s=0.05)
    views = await asyncio.gather(*(cache.get(force=True) for _ in range(10)))
    assert reads[0] == 1 and all(view is views[0] for view in views)


@pytest.mark.parametrize("violation", ["hello_hotkey", "unannounced_bundle", "foreign_bundle", "binary", "lease",
                                       "oversized_bundle", "too_many_devices"])
async def test_rule_violations_close_the_link(world: World, service: ValidatorService, url: str,
                                              violation: str) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=10), SimPhoneSpec(index=1, seed=11)])
    other = await world.add_miner(2, [SimPhoneSpec(index=0, seed=12)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    host = ProbeHost(url, miner, service.hotkey)
    miner.host = host
    if violation == "hello_hotkey":
        await host.connect(hello_hotkey=other.hotkey)
    else:
        await host.connect()
        await eventually(lambda: _has_all(service, world, miner))
        if violation == "unannounced_bundle":
            await host.push(await make_bundle(world, other, other.phones[0], period))
        elif violation == "foreign_bundle":
            bundle = await make_bundle(world, miner, miner.phones[0], period)
            await host.push(bundle.model_copy(update={"miner_hotkey": other.hotkey}))
        elif violation == "binary":
            assert host.ws is not None
            await host.ws.send(b"\x00\x01")
        elif violation == "oversized_bundle":  # schema-valid, but no real bundle is anywhere near 128 KiB
            bundle = await make_bundle(world, miner, miner.phones[0], period)
            await host.push(bundle.model_copy(update={"identity_chain": [b64e(b"\x30" * 16_000)] * 8}))
        elif violation == "too_many_devices":
            from .helpers import announcement

            junk = (await announcement(miner, miner.phones[0])).model_copy(
                update={"identity_chain": [b64e(b"junk 0"), b64e(b"junk 1")]})
            for i in range(MAX_DEVICES_PER_HOST - 1):  # 2 phones announced + 510 junk = 512, then one more
                await host.send_raw(DeviceUpdate(device=junk.model_copy(update={"device_pub": f"{i:064x}"}))
                                    .model_dump_json())
        else:
            await host.send_raw('{"type": "lease_failed", "lease_id": "ls_' + "0" * 24 + '", "error": "x"}')
    assert await host.wait_closed() == 1008
    await eventually(lambda: _no_link(service, miner))


async def _no_link(service: ValidatorService, miner: Miner) -> bool:
    return miner.hotkey not in service.hub.connected_miners()


async def test_device_gone_and_reconnect_replaces_the_link(world: World, service: ValidatorService, url: str) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=13)])
    first = await _connected(world, service, url, miner)
    second = ProbeHost(url, miner, service.hotkey)
    await second.connect()
    assert await first.wait_closed() == 1000
    from .helpers import device_pub_of

    device_pub = await device_pub_of(miner, miner.phones[0])
    await eventually(lambda: _live(service, device_pub))
    await second.send_raw(DeviceGone(device_pub=device_pub).model_dump_json())
    await eventually(lambda: _gone(service, device_pub))
    await second.close()
    await asyncio.sleep(0)


async def _live(service: ValidatorService, device_pub: str) -> bool:
    return service.hub.has_device(device_pub)


async def _gone(service: ValidatorService, device_pub: str) -> bool:
    return not service.hub.has_device(device_pub)


async def test_another_miners_announcement_claims_nothing(world: World, service: ValidatorService,
                                                          url: str) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=14)])
    thief = await world.add_miner(2, [SimPhoneSpec(index=0, seed=15)])
    await _connected(world, service, url, miner)
    from .helpers import announcement, device_pub_of

    stolen = await announcement(miner, miner.phones[0])
    host = ProbeHost(url, thief, service.hotkey)
    await host.connect(extra=[stolen])
    await eventually(lambda: _has_all(service, world, thief))
    assert await host.wait_closed(0.3) is None  # ignored, not punished
    pub = await device_pub_of(miner, miner.phones[0])
    assert service.hub.has_device(pub)
    assert await service.hub.sign_nonce(pub, "0" * 64, 0.5, miner_hotkey=thief.hotkey) is None
    await host.close()


def _forged(stolen: DeviceAnnouncement) -> DeviceAnnouncement:
    """Another miner's claim on ``stolen``'s device_pub: a junk chain and a spec of its own."""
    spec = stolen.spec.model_copy(update={"model": "Pixel 1", "model_slug": "pixel-1",
                                          "screen": ScreenInfo(width=100, height=100, density_dpi=100)})
    return stolen.model_copy(update={"spec": spec, "identity_chain": [b64e(b"junk 0"), b64e(b"junk 1")]})


async def _squat_and_return(world: World, service: ValidatorService, url: str, victim: Miner, thief: Miner,
                            period: int) -> None:
    """The thief announces the victim's phone first; the victim comes back and keeps everything."""
    from .helpers import announcement, device_pub_of

    stolen = await announcement(victim, victim.phones[0])
    squatter = ProbeHost(url, thief, service.hotkey, mode="garbage")
    await squatter.connect(extra=[_forged(stolen), stolen])  # a junk chain, and the victim's chain copied
    pub = await device_pub_of(victim, victim.phones[0])
    await asyncio.sleep(0.2)
    assert not service.hub.has_device(pub)
    host = ProbeHost(url, victim, service.hotkey)
    victim.host = host
    await host.connect()  # never refused
    await eventually(lambda: _live(service, pub))
    assert not squatter.closed and not host.closed
    assert await service.store.device_spec_json(pub, thief.hotkey) is None
    spec = await service.store.device_spec_json(pub, victim.hotkey)
    assert spec is not None and ScreenInfo.model_validate(json.loads(spec)["screen"]).width == 1080
    target = await _target(service, world, victim, period)
    row = await service.prober.probe(target)
    assert (row.outcome, row.path) == (ProbeOutcome.OK.value, "link") and squatter.sign_requests == 0
    verdict = (await active_devices(service.store, period))[pub]
    assert verdict.ok and verdict.miner_hotkey == victim.hotkey
    assert await service.hidden_jobs.ensure_account()
    (job,) = [t for t in await service.hidden_jobs.candidates() if t.device_pub == pub]
    assert job.verdict == verdict
    offer = job.offer.model_copy(update={"screen": ScreenInfo(width=720, height=1280, density_dpi=320)})
    expected = await service.hidden_jobs._expected(JobTarget(offer, verdict))  # noqa: SLF001
    assert (expected.screen.width, expected.screen.height) == (1080, 2400)  # the proven announcement wins
    await squatter.close()
    await host.close()


async def test_a_squatter_cannot_take_a_phone_after_a_link_drop(world: World, service: ValidatorService,
                                                                url: str) -> None:
    victim = await world.add_miner(1, [SimPhoneSpec(index=0, seed=16)])
    thief = await world.add_miner(2, [])
    first = await _connected(world, service, url, victim)
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    await _target(service, world, victim, period)
    await first.close()
    await eventually(lambda: _no_link(service, victim))
    await world.enter_attest_period(period + 1)
    await _squat_and_return(world, service, url, victim, thief, period + 1)


async def test_a_squatter_cannot_take_a_phone_after_a_validator_restart(world: World, tmp_path: Path) -> None:
    victim = await world.add_miner(1, [SimPhoneSpec(index=0, seed=17)])
    thief = await world.add_miner(2, [])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    for _ in range(2):  # the same state directory: the second service starts with empty link maps
        service = validator_service(world, tmp_path / "validator")
        await service.start()
        try:
            async with serve(service.app) as port:
                url = f"ws://127.0.0.1:{port}{PROBE_PATH}"
                await _squat_and_return(world, service, url, victim, thief, period)
        finally:
            await service.close()


async def test_a_foreign_spec_never_rejects_the_owners_relayed_bundle(world: World, service: ValidatorService,
                                                                       url: str) -> None:
    from .helpers import announcement

    victim = await world.add_miner(1, [SimPhoneSpec(index=0, seed=18)])
    thief = await world.add_miner(2, [])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    squatter = ProbeHost(url, thief, service.hotkey)
    stolen = await announcement(victim, victim.phones[0])
    evil = stolen.model_copy(update={"spec": stolen.spec.model_copy(update={"model": "Evil Phone",
                                                                            "model_slug": "evil-phone"})})
    await squatter.connect(extra=[evil])
    await asyncio.sleep(0.2)
    await squatter.close()
    bundle = await make_bundle(world, victim, victim.phones[0], period)
    await service.bundles.submit(bundle, None, "relay")
    await service.bundles.verify_pending()
    (row,) = [r for r in await service.store.verdicts() if r.device_pub == bundle.device_pub]
    assert row.ok and row.miner_hotkey == victim.hotkey


# ---------------------------------------------------------------------------------------------- deadlines (SEC2-1)


async def _public_target(world: World, service: ValidatorService, miner: Miner, port: int, period: int) -> ProbeTarget:
    """``miner``'s phone, reachable only through its axon at ``port``."""
    world.gateway.relay_up = False
    assert (await world.chain.serve_endpoint(world.netuid, "127.0.0.1", port, miner.keys)).success
    await service.metagraph.get(force=True)
    return await _target(service, world, miner, period)


async def test_a_dripping_public_endpoint_is_a_timeout_within_its_deadline(world: World,
                                                                          service: ValidatorService) -> None:
    """SEC2-1: httpx's timeouts bound each socket read only, so an axon that sends its answer a byte at a time held
    the probe (and with it every probe round) for as long as it liked."""
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=21)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    app = FastAPI()

    @app.post(PUBLIC_NONCE_PATH)
    async def drip() -> StreamingResponse:
        async def body() -> AsyncIterator[bytes]:
            for _ in range(600):
                yield b" "
                await asyncio.sleep(0.05)

        return StreamingResponse(body(), media_type="application/json")

    async with serve(app) as port:
        target = await _public_target(world, service, miner, port, period)
        started = time.monotonic()
        row = await asyncio.wait_for(service.prober.probe(target), timeout=10)
    assert (row.outcome, row.path) == (ProbeOutcome.TIMEOUT.value, "public")
    assert time.monotonic() - started < public_wait_s(world.settings.timing.probe_timeout_s) + 1


@pytest.mark.parametrize("declared", [False, True])
async def test_a_huge_public_answer_is_never_read(world: World, service: ValidatorService, declared: bool) -> None:
    """SEC2-1: the prober reads at most MAX_PUBLIC_ANSWER_BYTES of a public answer (a declared longer one not at
    all), so a miner cannot make every validator that probes it buffer an answer of any size."""
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=22)])
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    chunk, chunks = b"x" * 65536, 512  # 32 MiB
    app = FastAPI()

    @app.post(PUBLIC_NONCE_PATH)
    async def huge() -> StreamingResponse:
        async def body() -> AsyncIterator[bytes]:
            for _ in range(chunks):
                yield chunk

        headers = {"content-length": str(len(chunk) * chunks)} if declared else None
        return StreamingResponse(body(), media_type="application/json", headers=headers)

    async with serve(app) as port:
        target = await _public_target(world, service, miner, port, period)
        tracemalloc.start()
        try:
            row = await service.prober.probe(target)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
    assert (row.outcome, row.path) == (ProbeOutcome.TIMEOUT.value, "public")
    assert peak < 2 * 1024 * 1024


async def test_a_probe_that_hangs_never_holds_the_round(world: World, service: ValidatorService, url: str,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    """SEC2-1: a whole probe is cut off after probe_deadline_s, so a target that hangs somewhere no path deadline
    covers never holds the round (the probe loop waits for every probe of a round)."""
    stuck = await world.add_miner(1, [SimPhoneSpec(index=0, seed=23)])
    honest = await world.add_miner(2, [SimPhoneSpec(index=0, seed=24)])
    await _connected(world, service, url, stuck)
    await _connected(world, service, url, honest)
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    stuck_pub = (await _target(service, world, stuck, period)).device_pub
    honest_pub = (await _target(service, world, honest, period)).device_pub
    sign_nonce = service.hub.sign_nonce

    async def hang(device_pub: str, nonce: str, timeout_s: float, *, miner_hotkey: str) -> NonceAnswer | None:
        if device_pub == stuck_pub:
            await asyncio.Event().wait()
        return await sign_nonce(device_pub, nonce, timeout_s, miner_hotkey=miner_hotkey)

    monkeypatch.setattr(service.hub, "sign_nonce", hang)
    monkeypatch.setattr(probes, "probe_deadline_s", lambda timeout_s: 0.5)
    rows = await asyncio.wait_for(service.prober.probe_all(), timeout=5)
    assert [(r.device_pub, r.outcome) for r in rows] == [(honest_pub, ProbeOutcome.OK.value)]


async def test_readiness_reports_a_probe_loop_that_ends_no_round(tmp_path: Path,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    """SEC2-1: /readyz says when no probe round ended for three probe intervals."""
    world = await build_world(tmp_path, timing={"probe_interval_s": 0.2, "probe_timeout_s": 0.1})
    service = validator_service(world, tmp_path / "v")
    await service.start()
    try:
        assert (await service.ready())["probes"]  # no round began yet
        await service.prober.probe_all()
        assert (await service.ready())["probes"]

        async def never() -> list[ProbeTarget]:
            await asyncio.Event().wait()
            return []

        monkeypatch.setattr(service.prober, "targets", never)
        stuck = asyncio.create_task(service.prober.probe_all())
        await asyncio.sleep(0.4)
        assert (await service.ready())["probes"]
        await asyncio.sleep(0.4)
        assert not (await service.ready())["probes"]
        stuck.cancel()
    finally:
        await service.close()
        await world.gateway.aclose()


# ---------------------------------------------------------------------------------------------- links the host closes


async def _asked(host: ProbeHost) -> bool:
    return host.sign_requests > 0


async def test_a_link_closed_on_a_pending_nonce_is_a_failed_probe(world: World, service: ValidatorService,
                                                                  url: str) -> None:
    """K.2 (INC-ECO-2): a host that closes its probe link when a nonce for a phone that cannot sign arrives made the
    probe UNKNOWN (never counted); now the closed link answers it as a failed probe."""
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=25)])
    host = await _connected(world, service, url, miner, mode="dodge")
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    target = await _target(service, world, miner, period)
    world.gateway.relay_up = False
    row = await service.prober.probe(target)
    assert (row.outcome, row.path) == (ProbeOutcome.TIMEOUT.value, "link") and host.sign_requests == 1


async def test_a_link_replaced_on_a_pending_nonce_answers_it_unsigned(world: World, service: ValidatorService,
                                                                      url: str) -> None:
    """K.2: a host that reconnects while a nonce is pending has replaced the link it was asked on."""
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=26)])
    silent = await _connected(world, service, url, miner, mode="silent")
    pub = await device_pub_of(miner, miner.phones[0])
    pending = asyncio.create_task(service.hub.sign_nonce(pub, "0" * 64, 10.0, miner_hotkey=miner.hotkey))
    await eventually(lambda: _asked(silent))
    again = ProbeHost(url, miner, service.hotkey)
    await again.connect()
    assert await asyncio.wait_for(pending, 5) == NonceAnswer(signature=None, error=LINK_CLOSED)
    await again.close()


async def test_a_validator_shutdown_leaves_a_pending_nonce_unreachable(world: World, service: ValidatorService,
                                                                       url: str) -> None:
    """K.2: links this validator closes itself reached no phone: their pending nonces never count."""
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=27)])
    silent = await _connected(world, service, url, miner, mode="silent")
    pub = await device_pub_of(miner, miner.phones[0])
    pending = asyncio.create_task(service.hub.sign_nonce(pub, "0" * 64, 10.0, miner_hotkey=miner.hotkey))
    await eventually(lambda: _asked(silent))
    await service.hub.close_all()
    assert await asyncio.wait_for(pending, 5) is None


async def test_a_replaced_link_stops_working_through_its_hello(world: World, service: ValidatorService, url: str,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    """DT2-1 / INC-DT-8: a link replaced while its Hello is checked stops there and owns nothing, so a host that
    reconnects (or reconnects on purpose, again and again) never stacks identity checks of replaced links."""
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=28), SimPhoneSpec(index=1, seed=29)])
    announce = service.hub._on_announce  # noqa: SLF001 - the identity check behind every announcement
    checked: list[str] = []
    started, release = asyncio.Event(), asyncio.Event()

    async def held_first(hotkey: str, ann: DeviceAnnouncement) -> bool:
        checked.append(ann.device_pub)
        if len(checked) == 1:
            started.set()
            await release.wait()
        return await announce(hotkey, ann)

    monkeypatch.setattr(service.hub, "_on_announce", held_first)
    stale = ProbeHost(url, miner, service.hotkey, mode="silent")
    await stale.connect()
    await asyncio.wait_for(started.wait(), 5)
    live = await _connected(world, service, url, miner)
    assert await stale.wait_closed() == 1000
    release.set()
    await asyncio.sleep(0.2)
    assert len(checked) == 3  # the stale link's first announcement, then the live link's two
    answer = await service.hub.sign_nonce(await device_pub_of(miner, miner.phones[0]), "0" * 64, 2.0,
                                          miner_hotkey=miner.hotkey)
    assert answer is not None and answer.signature is not None and stale.sign_requests == 0
    await live.close()


async def test_a_replaced_link_handles_none_of_its_queued_messages(world: World, service: ValidatorService, url: str,
                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    """DT2-1 / INC-DT-8: messages a host queued on a link before it reconnected are dropped with the link."""
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=30), SimPhoneSpec(index=1, seed=31)])
    announce = service.hub._on_announce  # noqa: SLF001 - the identity check behind every announcement
    checked: list[str] = []
    started, release = asyncio.Event(), asyncio.Event()

    async def held_third(hotkey: str, ann: DeviceAnnouncement) -> bool:
        checked.append(ann.device_pub)
        if len(checked) == 3:  # the first DeviceUpdate after the Hello's two phones
            started.set()
            await release.wait()
        return await announce(hotkey, ann)

    monkeypatch.setattr(service.hub, "_on_announce", held_third)
    stale = await _connected(world, service, url, miner, mode="silent")
    for phone in miner.phones:
        await stale.send_raw(DeviceUpdate(device=await announcement(miner, phone)).model_dump_json())
    await asyncio.wait_for(started.wait(), 5)
    await asyncio.sleep(0.1)  # the second DeviceUpdate waits in the link's queue
    live = await _connected(world, service, url, miner)
    assert await stale.wait_closed() == 1000
    release.set()
    await asyncio.sleep(0.2)
    assert len(checked) == 5  # the stale Hello's two, its first DeviceUpdate, the live Hello's two
    await live.close()
