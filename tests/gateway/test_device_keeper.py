"""Regression (integration): a cloned phone never takes the original's place at the gateway.

The first phone admitted for a private ``device_id`` is its keeper, persisted across gateway restarts. A clone
(same serial and model on another miner) is admitted only while the keeper is away, and is withdrawn as soon as
the keeper is back, whichever host reconnects first.
"""

from __future__ import annotations

from spare.protocol.status import RejectReason

from .env import Env, EnvFactory, phone, until

SERIAL = "SPARECLONE0001"  # synthetic test serial


def admitted(env: Env, device_pub: str) -> bool:
    device = env.gw.registry.get(device_pub)
    return device is not None and device.admitted


async def test_the_keeper_wins_after_reconnects_and_restarts(make_env: EnvFactory) -> None:
    env = await make_env()
    original = await env.add_host(0, [phone(0, serial=SERIAL, seed=1)])
    await env.admitted(1)
    (keeper,) = original.device_pubs
    clone_host = await env.add_host(1, [phone(0, serial=SERIAL, seed=2)])
    (clone,) = clone_host.device_pubs
    assert keeper != clone

    def is_duplicate() -> bool:
        device = env.gw.registry.get(clone)
        return device is not None and RejectReason.DUPLICATE.value in device.reasons

    await until(is_duplicate, within=10)
    assert admitted(env, keeper) and not admitted(env, clone)

    # The keeper's host drops: the clone may serve meanwhile.
    await original.drop()
    await until(lambda: admitted(env, clone), within=10)
    # The keeper returns: it is admitted again and the clone is withdrawn.
    await original.connect()
    await until(lambda: admitted(env, keeper) and not admitted(env, clone), within=10)

    # A gateway restart where the clone's host reconnects first does not hand the clone the device_id.
    device_id = _device_id(env, keeper)
    await env.stop_gateway()
    await original.drop()
    await clone_host.drop()
    await env.start_gateway()
    assert env.gw.registry.keeper_of(device_id) == keeper  # restored from the database
    await clone_host.connect()
    await until(lambda: admitted(env, clone), within=10)
    await original.connect()
    await until(lambda: admitted(env, keeper) and not admitted(env, clone), within=10)


def _device_id(env: Env, device_pub: str) -> str:
    device = env.gw.registry.get(device_pub)
    assert device is not None
    verdict = device.best_verdict(env.gw.registry.attest_period)
    assert verdict is not None and verdict.device_id is not None
    return verdict.device_id
