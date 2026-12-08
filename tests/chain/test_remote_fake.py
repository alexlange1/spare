"""RemoteFakeChain against the spare-fakechain app: parity with the in-process fake and error mapping."""

from __future__ import annotations

import asyncio
import contextlib
import socket
import sys
import time
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest

from spare.chain import (
    AdminError,
    ChainAdapter,
    ChainAdmin,
    ChainError,
    ChainUnavailable,
    StateUnavailable,
    SubnetNotFound,
)
from spare.chain.fake import FakeChain, FakeChainControl
from spare.chain.fake_server import create_app, decode_signer, encode_signer
from spare.chain.remote_fake import RemoteFakeChain

from .helpers import TAO, Addr, build_net, bundle, run_epoch


@pytest.fixture
async def served() -> AsyncIterator[tuple[FakeChain, RemoteFakeChain]]:
    backend = FakeChain()
    transport = httpx.ASGITransport(app=create_app(backend, manage_lifecycle=False))
    remote = RemoteFakeChain("http://fakechain.test", transport=transport)
    await remote.connect()
    yield backend, remote
    await remote.close()


def test_remote_fake_chain_implements_the_contracts() -> None:
    remote = RemoteFakeChain("http://127.0.0.1:8790")
    assert isinstance(remote, ChainAdapter)
    assert isinstance(remote, ChainAdmin)
    assert isinstance(remote, FakeChainControl)
    assert remote.network == "mock"


def test_signers_travel_as_addresses_only() -> None:
    key = bundle("v")
    wire = encode_signer(key)
    assert wire == {"coldkey": "v-cold", "hotkey": "v-hot"}
    back = decode_signer(wire)
    assert (back.coldkey_ss58, back.hotkey_ss58, back.coldkey) == ("v-cold", "v-hot", None)
    assert encode_signer(bundle("c", hotkey=False)) == {"coldkey": "c-cold", "hotkey": None}
    with pytest.raises(ValueError):
        decode_signer({"hotkey": "x"})


async def _scenario(chain: Any) -> list[Any]:
    """Exercise every adapter, admin and control call; return everything observable."""
    net = await build_net(chain)
    netuid = net.netuid
    out: list[Any] = [netuid, await chain.genesis_hash()]
    out.append(await chain.set_weights(netuid, {3: 2.0, 4: 1.0}, net.validators[0], version_key=0))
    out.append(await chain.commit(netuid, "sp1|1|" + "cd" * 32, net.owner))
    out.append(await chain.stake_burn(netuid, 2 * TAO, net.owner, hotkey_ss58="owner-hot", limit_price_rao=None))
    out.append(await chain.serve_endpoint(netuid, "10.0.0.7", 8731, net.miners[0]))
    out.append(await chain.set_service(netuid, "http://127.0.0.1:8710/services", net.owner))
    await chain.sudo_set(netuid, "gamma_enabled", True)
    await chain.set_tao_usd(400_000_000)
    out.append(await chain.mint_gamma(netuid, net.miners[1], TAO))
    out.append(await chain.spend_gamma(netuid, "owner-hot", "miner1-hot", 10**9))
    await chain.set_alpha_price(netuid, 3 * TAO, 2 * TAO)
    await chain.set_miner_emission(netuid, 5 * TAO)
    await run_epoch(chain, netuid)
    head = await chain.current_block()
    out += [
        head,
        await chain.finalized_block(),
        await chain.block_hash(head),
        await chain.block_timestamp_ms(head),
        await chain.block_time_s(),
        await chain.metagraph(netuid),
        await chain.metagraph(netuid, head - 5),
        await chain.get_commitment(netuid, "owner-hot"),
        await chain.get_commitment(netuid, "owner-hot", 1),
        await chain.commitment_history(netuid, "owner-hot", 0, head),
        await chain.buyback_events(netuid, 0, head),
        await chain.emission_snapshot(netuid, head),
        await chain.tao_usd_uusd(),
        await chain.tao_usd_uusd(1),
        await chain.gamma_spent(netuid, "owner-hot", "miner1-hot", head),
        await chain.gamma_spends(netuid, "owner-hot", head),
        await chain.account_nonce("owner-cold"),
        await chain.service_url(netuid, "owner-hot"),
        await chain.wait_for_block(head, 1.0),
    ]
    return out


async def test_remote_matches_in_process_fake(served: tuple[FakeChain, RemoteFakeChain]) -> None:
    _, remote = served
    expected = await _scenario(FakeChain())
    assert await _scenario(remote) == expected


async def test_errors_cross_the_wire(served: tuple[FakeChain, RemoteFakeChain]) -> None:
    backend, remote = served
    with pytest.raises(SubnetNotFound):
        await remote.metagraph(42)
    with pytest.raises(ChainUnavailable):
        await remote.block_hash(10)
    with pytest.raises(ValueError):
        await remote.commit(2, "", bundle("x"))
    with pytest.raises(AdminError) as excinfo:
        await remote.ensure_subnet(bundle("broke"))
    assert excinfo.value.name == "NotEnoughBalanceToStake"
    with pytest.raises(TimeoutError):
        await remote.wait_for_block(50, timeout_s=0.05)
    await backend.mine(10)
    await remote.set_state_pruning(2)
    with pytest.raises(StateUnavailable):
        await remote.tao_usd_uusd(block=1)
    await remote.set_unavailable(True)
    with pytest.raises(ChainUnavailable):
        await remote.current_block()
    assert await remote.mine(1) == 12  # the failed registration took block 1
    await remote.set_unavailable(False)
    await remote.set_block_time(0.5)
    await remote.set_finality_lag(0)
    assert await remote.finalized_block() == 12
    with pytest.raises(ChainError):
        await remote._call("no_such_method")


async def test_bad_requests_are_rejected(served: tuple[FakeChain, RemoteFakeChain]) -> None:
    backend, _ = served
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(backend, manage_lifecycle=False)), base_url="http://t"
    ) as client:
        assert (await client.get("/healthz")).json() == {"ok": True, "network": "mock"}
        not_json = await client.post("/rpc/current_block", content=b"nope")
        assert not_json.status_code == 400
        wrong_shape = await client.post("/rpc/current_block", json={"params": [1]})
        assert wrong_shape.status_code == 400
        wrong_type = await client.post("/rpc/block_hash", json={"params": {"block": "1"}})
        assert wrong_type.json()["error"]["type"] == "invalid_argument"
        missing = await client.post("/rpc/block_hash", json={"params": {}})
        assert missing.status_code == 400


async def test_unreachable_server_is_chain_unavailable() -> None:
    remote = RemoteFakeChain(f"http://127.0.0.1:{_free_port()}", timeout_s=0.5)
    with pytest.raises(ChainUnavailable):
        await remote.current_block()
    await remote.close()


async def test_remote_signers_need_no_private_keys(served: tuple[FakeChain, RemoteFakeChain]) -> None:
    _, remote = served
    owner = bundle("owner")
    await remote.fund(owner.coldkey_ss58, 2_000 * TAO)
    netuid = await remote.ensure_subnet(owner)
    public_only = type(owner)(coldkey=None, coldkeypub=Addr("owner-cold"), hotkey=Addr("owner-hot"))
    assert (await remote.commit(netuid, "sp1|0|x", public_only)).success


def _free_port() -> int:
    with contextlib.closing(socket.socket()) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def test_fakechain_server_process_shares_one_auto_mining_chain() -> None:
    port = _free_port()
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "spare.chain.fake_server",
        "--port",
        str(port),
        "--block-time",
        "0.05",
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        first = RemoteFakeChain(f"http://127.0.0.1:{port}", timeout_s=2)
        second = RemoteFakeChain(f"http://127.0.0.1:{port}", timeout_s=2)
        deadline = time.monotonic() + 20
        while True:
            try:
                await first.current_block()
                break
            except ChainUnavailable:
                if time.monotonic() > deadline:
                    raise
                await asyncio.sleep(0.1)
        head = await first.wait_for_block(5, timeout_s=5)
        assert head >= 5
        assert await second.block_hash(5) == await first.block_hash(5)
        assert abs(await second.block_timestamp_ms(head) - time.time() * 1000) < 10_000
        owner = bundle("owner")
        await first.fund(owner.coldkey_ss58, 2_000 * TAO)
        netuid = await first.ensure_subnet(owner)
        committed = await first.commit(netuid, "sp1|9|z", owner)
        seen = await second.get_commitment(netuid, "owner-hot")
        assert seen is not None and seen.block == committed.block
        await first.close()
        await second.close()
    finally:
        process.terminate()
        await asyncio.wait_for(process.wait(), timeout=10)
