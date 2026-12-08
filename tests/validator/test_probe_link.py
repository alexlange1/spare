"""The probe link (``WS /v1/probe``) and liveness probes through each path, including UNKNOWN."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

import pytest
import websockets
from fastapi import Depends, FastAPI

from spare.chain.keys import dev_bundle
from spare.config import SimPhoneSpec
from spare.net.btauth import btauth_dependency, websocket_headers
from spare.protocol.attest import NonceRequest, NonceResponse
from spare.protocol.common import b64e
from spare.protocol.hub import PROBE_PATH, PUBLIC_NONCE_PATH, DeviceGone
from spare.protocol.renter import ErrorCode
from spare.protocol.status import ProbeOutcome
from spare.validator.probes import ProbeTarget
from spare.validator.service import ValidatorService

from .helpers import MOCK, Miner, ProbeHost, World, eventually, make_bundle, serve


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


@pytest.mark.parametrize("violation", ["hello_hotkey", "unannounced_bundle", "foreign_bundle", "binary", "lease"])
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


async def test_device_live_on_another_link_is_refused(world: World, service: ValidatorService, url: str) -> None:
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=14)])
    thief = await world.add_miner(2, [SimPhoneSpec(index=0, seed=15)])
    await _connected(world, service, url, miner)
    from .helpers import announcement

    stolen = await announcement(miner, miner.phones[0])
    host = ProbeHost(url, thief, service.hotkey)
    await host.connect(extra=[stolen])
    assert await host.wait_closed() == 1008
    await host.close()
