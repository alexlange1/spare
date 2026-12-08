"""AgentClient: typed ops, pipelining, timeouts, framing limits and result validation."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from spare.attestation.bundle import verify_nonce_signature
from spare.phones.agent_client import (
    AgentClient,
    AgentConnectionError,
    AgentError,
    AgentProtocolError,
    AgentTimeoutError,
    memory_pipe,
    parse_patch_level,
)
from spare.protocol.agent import MAX_LINE_BYTES
from spare.protocol.receipts import ReceiptKind
from tests.fixtures.phones.fakes import (
    ALICE,
    CERT_A,
    CERT_B,
    DEVICE_PUB,
    GATEWAY_NONCE,
    KID_SPKI,
    LEASE_ID,
    VALIDATOR,
    AgentFailure,
    FakeAgent,
    make_receipt,
)


@pytest.fixture
async def agent() -> AsyncIterator[FakeAgent]:
    fake = FakeAgent()
    yield fake
    await fake.stop()


@pytest.fixture
async def client(agent: FakeAgent) -> AsyncIterator[AgentClient]:
    (c_reader, c_writer), (s_reader, s_writer) = memory_pipe()
    server = asyncio.create_task(agent.serve(s_reader, s_writer))
    async with AgentClient(c_reader, c_writer, default_timeout_s=2.0) as c:
        yield c
    server.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await server


RawHandler = Callable[[dict[str, Any], asyncio.StreamWriter], Awaitable[None]]


async def raw_client(handler: RawHandler, **kwargs: Any) -> tuple[AgentClient, asyncio.Task[None]]:
    """A client whose peer runs ``handler`` for each request line (full control over the bytes sent back)."""
    (c_reader, c_writer), (s_reader, s_writer) = memory_pipe()

    async def serve() -> None:
        try:
            while line := await s_reader.readline():
                await handler(json.loads(line), s_writer)
        finally:
            s_writer.close()

    task = asyncio.create_task(serve())
    client = AgentClient(c_reader, c_writer, **kwargs)
    client.start()
    return client, task


async def shutdown(client: AgentClient, task: asyncio.Task[None]) -> None:
    await client.close()
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task


def respond(writer: asyncio.StreamWriter, req: dict[str, Any], result: dict[str, Any]) -> None:
    writer.write(json.dumps({"id": req["id"], "ok": True, "result": result, "error": None}).encode() + b"\n")


# ------------------------------------------------------------------ typed ops


async def test_hello_parses_device_facts(client: AgentClient) -> None:
    hello = await client.hello()
    assert hello.model == "Pixel 8a"
    assert hello.os_patch_level == 202611
    assert hello.screen.width == 1080 and hello.screen.density_dpi == 420
    assert hello.device_owner and hello.strongbox and hello.boot_id == "boot-1"
    assert hello.headless_system_user is False and hello.multi_user is True


async def test_identity_and_enroll(client: AgentClient, agent: FakeAgent) -> None:
    identity = await client.identity()
    assert identity.identity_chain == [CERT_A, CERT_B]
    assert identity.device_pub == DEVICE_PUB
    with pytest.raises(AgentError) as err:
        await client.enroll(ALICE)
    assert err.value.code == "already_enrolled" and err.value.op == "enroll"
    forced = await client.enroll(ALICE, force=True)
    assert forced.device_pub == DEVICE_PUB
    assert agent.requests[-1]["args"] == {"miner_hotkey": ALICE, "force": True}


async def test_not_enrolled_error(client: AgentClient, agent: FakeAgent) -> None:
    agent.enrolled = False
    with pytest.raises(AgentError, match="not_enrolled"):
        await client.identity()


async def test_serial_attest_and_sign_nonce(client: AgentClient, agent: FakeAgent) -> None:
    proof = await client.serial_attest("ef" * 32, ALICE)
    assert proof.serial_chain == [b"serial-leaf", CERT_B]
    assert proof.identity_sig == b"bundle-sig"
    assert agent.requests[-1]["args"] == {"anchor_block_hash_hex": "ef" * 32, "miner_hotkey": ALICE}
    sig = await client.sign_nonce("12" * 32, VALIDATOR)
    assert agent.requests[-1]["args"] == {"nonce_hex": "12" * 32, "validator_hotkey": VALIDATOR} and sig


async def test_session_lifecycle(client: AgentClient) -> None:
    started = await client.session_start(LEASE_ID, GATEWAY_NONCE, ALICE)
    assert started.user_id == 10
    assert started.receipt.body.kind is ReceiptKind.START and started.receipt.body.seq == 0
    with pytest.raises(AgentError, match="session_open"):
        await client.session_start(LEASE_ID, GATEWAY_NONCE, ALICE)
    tick = await client.session_tick(LEASE_ID, 1)
    assert tick.body.kind is ReceiptKind.TICK and tick.body.seq == 1 and tick.body.served_ms == 500
    status = await client.status()
    assert status.open_lease_id == LEASE_ID and status.current_user == 10 and status.users == [0, 10]
    end = await client.session_end(LEASE_ID)
    assert end.body.kind is ReceiptKind.END
    with pytest.raises(AgentError, match="no_session"):
        await client.session_end(LEASE_ID)


async def test_status_and_policy(client: AgentClient) -> None:
    status = await client.status()
    assert status.battery_pct == 80 and status.charging is True and status.temp_c == 31.5
    assert status.open_lease_id is None and status.current_user == 0
    assert await client.policy_apply() == ["no_factory_reset", "no_safe_boot"]


async def test_unsupported_op_maps_to_agent_error(client: AgentClient, agent: FakeAgent) -> None:
    def refuse(args: dict[str, Any]) -> dict[str, Any]:
        raise AgentFailure("unsupported")

    agent.overrides["policy_apply"] = refuse
    with pytest.raises(AgentError) as err:
        await client.policy_apply()
    assert err.value.code == "unsupported"


# ------------------------------------------------------------------ pipelining and timeouts


async def test_pipelined_requests_complete_out_of_order(client: AgentClient, agent: FakeAgent) -> None:
    release = asyncio.Event()

    async def slow_start(args: dict[str, Any]) -> dict[str, Any]:
        await release.wait()
        return agent.handle_session_start(args)

    agent.overrides["session_start"] = slow_start
    start = asyncio.create_task(client.session_start(LEASE_ID, GATEWAY_NONCE, ALICE))
    await asyncio.sleep(0.01)
    sig = await asyncio.wait_for(client.sign_nonce("34" * 32, VALIDATOR), 1.0)  # not blocked by the slow op
    assert sig
    assert not start.done() and client.pending_count == 1
    release.set()
    assert (await start).user_id == 10
    ids = [r["id"] for r in agent.requests]
    assert ids == sorted(ids) and len(set(ids)) == len(ids)


async def test_timeout_then_late_response_is_dropped(client: AgentClient, agent: FakeAgent) -> None:
    release = asyncio.Event()

    async def stuck(args: dict[str, Any]) -> dict[str, Any]:
        await release.wait()
        return agent.handle_status(args)

    agent.overrides["status"] = stuck
    with pytest.raises(AgentTimeoutError):
        await client.status(timeout_s=0.05)
    assert client.pending_count == 0
    release.set()
    await asyncio.sleep(0.01)
    del agent.overrides["status"]
    assert (await client.status()).boot_id == "boot-1"
    assert not client.closed


async def test_many_concurrent_requests(client: AgentClient) -> None:
    nonces = [f"{i:064x}" for i in range(50)]
    sigs = await asyncio.gather(*(client.sign_nonce(n, VALIDATOR) for n in nonces))
    assert all(verify_nonce_signature(KID_SPKI, n, VALIDATOR, DEVICE_PUB, sig) for n, sig in zip(nonces, sigs,
                                                                                                strict=True))


# ------------------------------------------------------------------ connection and framing


async def test_eof_fails_pending_and_future_requests() -> None:
    async def hang_up(req: dict[str, Any], writer: asyncio.StreamWriter) -> None:
        writer.close()

    client, task = await raw_client(hang_up)
    with pytest.raises(AgentConnectionError):
        await client.status()
    assert client.closed
    with pytest.raises(AgentConnectionError):
        await client.status()
    await shutdown(client, task)


async def test_close_fails_pending_requests() -> None:
    async def never(req: dict[str, Any], writer: asyncio.StreamWriter) -> None:
        return None

    client, task = await raw_client(never)
    pending = asyncio.create_task(client.status())
    await asyncio.sleep(0.01)
    await client.close()
    with pytest.raises(AgentConnectionError):
        await pending
    await client.close()  # idempotent
    await shutdown(client, task)


async def test_response_split_across_writes_and_blank_lines() -> None:
    async def dribble(req: dict[str, Any], writer: asyncio.StreamWriter) -> None:
        line = json.dumps({"id": req["id"], "ok": True, "result": {"applied": ["a"]}, "error": None}).encode()
        writer.write(b"\n")
        for i in range(0, len(line), 7):
            writer.write(line[i : i + 7])
            await asyncio.sleep(0)
        writer.write(b"\n")

    client, task = await raw_client(dribble)
    assert await client.policy_apply() == ["a"]
    await shutdown(client, task)


async def test_oversized_line_is_a_protocol_error() -> None:
    async def flood(req: dict[str, Any], writer: asyncio.StreamWriter) -> None:
        writer.write(b"x" * 5000)

    client, task = await raw_client(flood, max_line_bytes=4096)
    with pytest.raises(AgentProtocolError):
        await client.status()
    assert client.closed
    await shutdown(client, task)


async def test_malformed_json_is_a_protocol_error() -> None:
    async def garbage(req: dict[str, Any], writer: asyncio.StreamWriter) -> None:
        writer.write(b"{not json\n")

    client, task = await raw_client(garbage)
    with pytest.raises(AgentProtocolError):
        await client.status()
    assert client.closed
    await shutdown(client, task)


async def test_unknown_response_id_is_ignored() -> None:
    async def stray_then_real(req: dict[str, Any], writer: asyncio.StreamWriter) -> None:
        respond(writer, {"id": req["id"] + 1000}, {"applied": ["stray"]})
        respond(writer, req, {"applied": ["real"]})

    client, task = await raw_client(stray_then_real)
    assert await client.policy_apply() == ["real"]
    await shutdown(client, task)


async def test_error_without_code_maps_to_internal() -> None:
    async def bare_error(req: dict[str, Any], writer: asyncio.StreamWriter) -> None:
        writer.write(json.dumps({"id": req["id"], "ok": False}).encode() + b"\n")

    client, task = await raw_client(bare_error)
    with pytest.raises(AgentError) as err:
        await client.status()
    assert err.value.code == "internal"
    await shutdown(client, task)


async def test_request_validation() -> None:
    (c_reader, c_writer), (_, s_writer) = memory_pipe()
    client = AgentClient(c_reader, c_writer)
    with pytest.raises(RuntimeError, match="start"):
        await client.status()
    client.start()
    with pytest.raises(ValueError, match="unknown agent op"):
        await client.request("sign_bytes", {})
    with pytest.raises(ValueError):
        AgentClient(c_reader, c_writer, default_timeout_s=0)
    await client.close()
    s_writer.close()


async def test_request_above_line_limit_is_refused() -> None:
    async def never(req: dict[str, Any], writer: asyncio.StreamWriter) -> None:
        return None

    client, task = await raw_client(never, max_line_bytes=1024)
    with pytest.raises(AgentProtocolError, match="line limit"):
        await client.sign_nonce("ab" * 32, "x" * 2000)
    assert client.pending_count == 0
    await shutdown(client, task)


async def test_tcp_streams_work_too(agent: FakeAgent) -> None:
    port = await agent.listen()
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    async with AgentClient(reader, writer) as client:
        assert (await client.hello()).model == "Pixel 8a"


async def test_memory_pipe_close_delivers_eof_both_ways() -> None:
    (a_reader, a_writer), (b_reader, b_writer) = memory_pipe()
    a_writer.write(b"ping\n")
    await a_writer.drain()
    assert await b_reader.readline() == b"ping\n"
    b_writer.write(b"pong\n")
    assert await a_reader.readline() == b"pong\n"
    a_writer.close()
    await a_writer.wait_closed()
    assert await b_reader.read() == b""
    assert await a_reader.read() == b""
    b_writer.write(b"lost")  # writes towards a closed peer vanish like on a socket
    with pytest.raises(ConnectionResetError):
        a_writer.write(b"x")
    b_writer.close()
    assert MAX_LINE_BYTES >= 1024


# ------------------------------------------------------------------ result validation


BAD_RESULTS: list[tuple[str, dict[str, Any]]] = [
    ("identity", {"identity_chain_b64": ["AAAA"], "device_pub": DEVICE_PUB}),
    ("identity", {"identity_chain_b64": ["AAAA", "!!"], "device_pub": DEVICE_PUB}),
    ("identity", {"identity_chain_b64": ["AAAA", "AAAA"], "device_pub": "AB" * 32}),
    ("identity", {"identity_chain_b64": ["AAAA", 5], "device_pub": DEVICE_PUB}),
    ("sign_nonce", {"sig_b64": ""}),
    ("sign_nonce", {}),
    ("status", {"current_user": 0, "users": ["0"], "boot_id": "b"}),
    ("status", {"current_user": 0, "users": [0], "boot_id": ""}),
    ("status", {"current_user": True, "users": [0], "boot_id": "b"}),
    ("status", {"current_user": 0, "users": [0], "boot_id": "b", "temp_c": "hot"}),
    ("status", {"current_user": 0, "users": [0], "boot_id": "b", "open_lease_id": 3}),
    ("policy_apply", {"applied": "all"}),
    ("session_tick", {"receipt": make_receipt(LEASE_ID, ReceiptKind.END, 1)}),
    ("session_tick", {"receipt": make_receipt("ls_" + "f" * 24, ReceiptKind.TICK, 1)}),
    ("session_tick", {"receipt": {"body": {}, "sig": "AAAA"}}),
    ("session_start", {"user_id": 10, "receipt": make_receipt(LEASE_ID, ReceiptKind.START, 3)}),
    ("session_start", {"user_id": 0, "receipt": make_receipt(LEASE_ID, ReceiptKind.START, 0)}),
    ("hello", {"screen": {"width": 0, "height": 1, "density_dpi": 1}}),
    ("hello", {k: v for k, v in FakeAgent().handle_hello({}).items() if k != "multi_user"}),
    ("hello", {**FakeAgent().handle_hello({}), "headless_system_user": "false"}),
]

CALLS: dict[str, Callable[[AgentClient], Awaitable[Any]]] = {
    "identity": lambda c: c.identity(),
    "sign_nonce": lambda c: c.sign_nonce("ab" * 32, VALIDATOR),
    "status": lambda c: c.status(),
    "policy_apply": lambda c: c.policy_apply(),
    "session_tick": lambda c: c.session_tick(LEASE_ID, 1),
    "session_start": lambda c: c.session_start(LEASE_ID, GATEWAY_NONCE, ALICE),
    "hello": lambda c: c.hello(),
}


@pytest.mark.parametrize(("op", "result"), BAD_RESULTS)
async def test_malformed_results_raise_protocol_error(op: str, result: dict[str, Any]) -> None:
    async def answer(req: dict[str, Any], writer: asyncio.StreamWriter) -> None:
        respond(writer, req, result)

    client, task = await raw_client(answer)
    with pytest.raises(AgentProtocolError):
        await CALLS[op](client)
    await shutdown(client, task)


@settings(max_examples=40, deadline=None)
@given(chain=st.lists(st.binary(min_size=1, max_size=300), min_size=2, max_size=8),
       sig=st.binary(min_size=1, max_size=120))
async def test_byte_fields_round_trip_exactly(chain: list[bytes], sig: bytes) -> None:
    async def answer(req: dict[str, Any], writer: asyncio.StreamWriter) -> None:
        respond(writer, req, {"serial_chain_b64": [base64.b64encode(c).decode() for c in chain],
                              "identity_sig_b64": base64.b64encode(sig).decode()})

    client, task = await raw_client(answer)
    proof = await client.serial_attest("00" * 32, ALICE)
    assert proof.serial_chain == chain and proof.identity_sig == sig
    await shutdown(client, task)


# ------------------------------------------------------------------ patch level


@pytest.mark.parametrize(
    ("value", "expected"),
    [(202611, 202611), ("2026-11", 202611), ("2026-11-05", 202611), (20261105, 202611), ("202601", 202601)],
)
def test_parse_patch_level(value: object, expected: int) -> None:
    assert parse_patch_level(value) == expected


@pytest.mark.parametrize("value", ["2026-13-01", "2026", "26-11", None, True, 1.5, "2026/11"])
def test_parse_patch_level_rejects(value: object) -> None:
    with pytest.raises(AgentProtocolError):
        parse_patch_level(value)


@given(year=st.integers(2000, 2999), month=st.integers(1, 12), day=st.integers(1, 31),
       style=st.sampled_from(["{y}-{m:02d}-{d:02d}", "{y}-{m:02d}", "{y}{m:02d}", "{y}{m:02d}{d:02d}"]))
def test_parse_patch_level_property(year: int, month: int, day: int, style: str) -> None:
    text = style.format(y=year, m=month, d=day)
    assert parse_patch_level(text) == year * 100 + month
    if "-" not in text:
        assert parse_patch_level(int(text)) == year * 100 + month
