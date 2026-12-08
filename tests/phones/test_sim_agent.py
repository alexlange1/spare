"""SimAgent: protocol conformance through AgentClient, attestation chains, receipts, persistence, reboots and
seed determinism."""

from __future__ import annotations

import asyncio
import json
import os
import stat
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from spare.attestation.bundle import AnchorBlock, BundleVerdict, VerifierConfig, verify_bundle, verify_nonce_signature
from spare.attestation.roots import TrustAnchors
from spare.attestation.simca import SimCA
from spare.attestation.status import StatusList
from spare.config import Network, Settings, SimPhoneSpec
from spare.crypto import p256
from spare.phones.agent_client import AgentClient, AgentConnectionError, AgentError, AgentTimeoutError
from spare.phones.sim import KeyStoreError, SimAgent, derive_serial
from spare.phones.sim.agent import AGENT_VERSION, FIRST_SESSION_USER_ID
from spare.phones.sim.keystore import IDENTITY_FILE, KEY_FILE
from spare.protocol.agent import (
    ERR_ALREADY_ENROLLED,
    ERR_BAD_ARGS,
    ERR_INTERNAL,
    ERR_NO_SESSION,
    ERR_NOT_ENROLLED,
    ERR_SESSION_OPEN,
    ERR_UNSUPPORTED,
)
from spare.protocol.attest import AttestationBundle, anchor_block, device_pub_from_spki, enroll_challenge
from spare.protocol.common import b64e
from spare.protocol.devices import HostInfo, SecurityLevel
from spare.protocol.receipts import ReceiptKind, receipt_preimage
from spare.protocol.status import RejectReason

HOTKEY = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
OTHER_HOTKEY = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
VALIDATOR = "5FLSigC9HGRKVhB9FiEo4Y3koPsNmBmLJbpXg2mp1hXcS59Y"
ANCHOR_HASH = "ab" * 32
NONCE = "cd" * 32
GATEWAY_NONCE = "ef" * 32
LEASE = "ls_" + "1" * 24
OTHER_LEASE = "ls_" + "2" * 24
NOW_MS = int(datetime(2026, 12, 8, 12, 0, tzinfo=UTC).timestamp() * 1000)
DEV_GENESIS = "11" * 32
PERIOD = 5


@dataclass
class ManualClock:
    wall: int = NOW_MS
    mono: int = 1_000_000

    def wall_ms(self) -> int:
        return self.wall

    def monotonic_ms(self) -> int:
        return self.mono

    def advance(self, ms: int) -> None:
        self.wall += ms
        self.mono += ms


@pytest.fixture(scope="module")
def ca() -> SimCA:
    return SimCA.from_seed(b"spare-sim-agent-tests")


@pytest.fixture
def clock() -> ManualClock:
    return ManualClock()


@dataclass
class Rig:
    """Agents and clients created by a test; closed at teardown."""

    ca: SimCA
    clock: ManualClock
    agents: list[SimAgent] = field(default_factory=list)
    clients: list[AgentClient] = field(default_factory=list)

    def agent(self, spec: SimPhoneSpec | None = None, state_dir: Path | None = None) -> SimAgent:
        agent = SimAgent(spec or SimPhoneSpec(index=0), self.ca, state_dir=state_dir, clock=self.clock)
        self.agents.append(agent)
        return agent

    def client(self, agent: SimAgent, timeout_s: float = 5.0) -> AgentClient:
        client = AgentClient(*agent.connect(), default_timeout_s=timeout_s)
        client.start()
        self.clients.append(client)
        return client


@pytest.fixture
async def rig(ca: SimCA, clock: ManualClock) -> AsyncIterator[Rig]:
    rig = Rig(ca, clock)
    yield rig
    for client in rig.clients:
        await client.close()
    for agent in rig.agents:
        await agent.aclose()


@pytest.fixture
async def client(rig: Rig) -> AgentClient:
    return rig.client(rig.agent())


def verifier(ca: SimCA) -> VerifierConfig:
    settings_ = Settings(network=Network.MOCK, trust_anchors="google+sim", status_list="none")
    anchors = TrustAnchors.from_settings(settings_, DEV_GENESIS, sim_root_spki_sha256=ca.root_spki_sha256)
    return VerifierConfig.from_settings(settings_, anchors)


async def bundle_verdict(client: AgentClient, ca: SimCA, hotkey: str = HOTKEY) -> BundleVerdict:
    config = verifier(ca)
    identity = await client.enroll(hotkey)
    proof = await client.serial_attest(ANCHOR_HASH, hotkey)
    block = anchor_block(PERIOD, config.attest_period_blocks)
    bundle = AttestationBundle(
        miner_hotkey=hotkey, device_pub=identity.device_pub, attest_period=PERIOD, anchor_block=block,
        anchor_block_hash=ANCHOR_HASH, identity_chain=[b64e(c) for c in identity.identity_chain],
        serial_chain=[b64e(c) for c in proof.serial_chain], identity_sig=b64e(proof.identity_sig),
        host=HostInfo(country="DE"), created_ms=NOW_MS)
    now = datetime.fromtimestamp(NOW_MS / 1000, tz=UTC)
    anchor = AnchorBlock(number=block, block_hash=ANCHOR_HASH, timestamp=now)
    return verify_bundle(bundle, config=config, anchor=anchor, current_attest_period=PERIOD,
                         status_list=StatusList.disabled_list(now=now), now=now)


def leaf_spki(chain: list[bytes]) -> bytes:
    from cryptography import x509

    return p256.spki_der_of(x509.load_der_x509_certificate(chain[0]).public_key())  # type: ignore[arg-type]


# ---------------------------------------------------------------------------------------------- conformance


async def test_hello_reports_the_spec(rig: Rig) -> None:
    spec = SimPhoneSpec(index=3, manufacturer="Samsung", brand="samsung", model="Galaxy S24", android_release="15",
                        sdk_int=35, patch_level=202610, security_level=SecurityLevel.STRONGBOX)
    agent = rig.agent(spec)
    hello = await rig.client(agent).hello()
    assert (hello.manufacturer, hello.brand, hello.model) == ("Samsung", "samsung", "Galaxy S24")
    assert (hello.android_release, hello.sdk_int, hello.os_patch_level) == ("15", 35, 202610)
    assert hello.strongbox and hello.device_owner and hello.id_attestation
    assert hello.agent_version == AGENT_VERSION
    assert hello.boot_id == agent.boot_id
    assert (hello.screen.width, hello.screen.height, hello.screen.density_dpi) == (1080, 2400, 420)
    assert hello.device == hello.product == "galaxys24"
    assert hello.headless_system_user is False and hello.multi_user is True


async def test_identity_before_enrollment_is_not_enrolled(client: AgentClient) -> None:
    with pytest.raises(AgentError) as info:
        await client.identity()
    assert info.value.code == ERR_NOT_ENROLLED


async def test_enroll_identity_and_force(client: AgentClient) -> None:
    first = await client.enroll(HOTKEY)
    assert first.device_pub == device_pub_from_spki(leaf_spki(first.identity_chain))
    again = await client.identity()
    assert again == first
    with pytest.raises(AgentError) as info:
        await client.enroll(HOTKEY)
    assert info.value.code == ERR_ALREADY_ENROLLED
    forced = await client.enroll(OTHER_HOTKEY, force=True)
    assert forced.device_pub != first.device_pub
    assert (await client.identity()).device_pub == forced.device_pub


@pytest.mark.parametrize("op", ["serial_attest", "sign_nonce", "session_start"])
async def test_key_ops_need_enrollment(client: AgentClient, op: str) -> None:
    calls = {
        "serial_attest": lambda: client.serial_attest(ANCHOR_HASH, HOTKEY),
        "sign_nonce": lambda: client.sign_nonce(NONCE, VALIDATOR),
        "session_start": lambda: client.session_start(LEASE, GATEWAY_NONCE, HOTKEY),
    }
    with pytest.raises(AgentError) as info:
        await calls[op]()
    assert info.value.code == ERR_NOT_ENROLLED


@pytest.mark.parametrize(("op", "args"), [
    ("enroll", {"miner_hotkey": "not-ss58"}),
    ("enroll", {"miner_hotkey": HOTKEY, "force": "yes"}),
    ("enroll", {}),
    ("serial_attest", {"anchor_block_hash_hex": "AB" * 32, "miner_hotkey": HOTKEY}),
    ("serial_attest", {"anchor_block_hash_hex": ANCHOR_HASH, "miner_hotkey": HOTKEY, "extra": 1}),
    ("sign_nonce", {"nonce_hex": "00", "validator_hotkey": VALIDATOR}),
    ("session_start", {"lease_id": "ls_short", "gateway_nonce": GATEWAY_NONCE, "miner_hotkey": HOTKEY}),
    ("session_tick", {"lease_id": 5}),
    ("hello", {"unexpected": True}),
])
async def test_bad_args(client: AgentClient, op: str, args: dict[str, object]) -> None:
    with pytest.raises(AgentError) as info:
        await client.request(op, args)
    assert info.value.code == ERR_BAD_ARGS


async def test_serial_attest_and_nonce_signatures(client: AgentClient, ca: SimCA) -> None:
    identity = await client.enroll(HOTKEY)
    proof = await client.serial_attest(ANCHOR_HASH, HOTKEY)
    assert 2 <= len(proof.serial_chain) <= 8
    assert leaf_spki(proof.serial_chain) != leaf_spki(identity.identity_chain)
    second = await client.serial_attest(ANCHOR_HASH, HOTKEY)
    assert leaf_spki(second.serial_chain) != leaf_spki(proof.serial_chain)  # fresh K_ser every time
    signature = await client.sign_nonce(NONCE, VALIDATOR)
    spki = leaf_spki(identity.identity_chain)
    assert verify_nonce_signature(spki, NONCE, VALIDATOR, identity.device_pub, signature)
    assert not verify_nonce_signature(spki, NONCE, OTHER_HOTKEY, identity.device_pub, signature)


async def test_session_lifecycle_and_errors(client: AgentClient, clock: ManualClock) -> None:
    identity = await client.enroll(HOTKEY)
    with pytest.raises(AgentError) as info:
        await client.session_tick(LEASE, 1)
    assert info.value.code == ERR_NO_SESSION
    started = await client.session_start(LEASE, GATEWAY_NONCE, HOTKEY)
    assert started.user_id == FIRST_SESSION_USER_ID
    assert started.receipt.body.seq == 0 and started.receipt.body.served_ms == 0
    assert started.receipt.body.device_pub == identity.device_pub
    with pytest.raises(AgentError) as info:
        await client.session_start(OTHER_LEASE, GATEWAY_NONCE, HOTKEY)
    assert info.value.code == ERR_SESSION_OPEN
    with pytest.raises(AgentError) as info:
        await client.session_tick(OTHER_LEASE, 1)
    assert info.value.code == ERR_NO_SESSION
    with pytest.raises(AgentError) as info:
        await client.enroll(OTHER_HOTKEY, force=True)
    assert info.value.code == ERR_SESSION_OPEN
    status = await client.status()
    assert (status.current_user, status.users, status.open_lease_id) == (started.user_id, [0, started.user_id], LEASE)
    clock.advance(1500)
    tick = await client.session_tick(LEASE, 1)
    assert (tick.body.seq, tick.body.served_ms, tick.body.kind) == (1, 1500, ReceiptKind.TICK)
    clock.advance(700)
    end = await client.session_end(LEASE)
    assert (end.body.seq, end.body.served_ms, end.body.kind) == (2, 2200, ReceiptKind.END)
    with pytest.raises(AgentError) as info:
        await client.session_end(LEASE)
    assert info.value.code == ERR_NO_SESSION
    status = await client.status()
    assert (status.current_user, status.users, status.open_lease_id) == (0, [0], None)
    nxt = await client.session_start(OTHER_LEASE, GATEWAY_NONCE, HOTKEY)
    assert nxt.user_id == FIRST_SESSION_USER_ID + 1


async def test_a_tick_asked_for_again_is_the_same_receipt(client: AgentClient, clock: ManualClock) -> None:
    await client.enroll(HOTKEY)
    await client.session_start(LEASE, GATEWAY_NONCE, HOTKEY)
    clock.advance(500)
    first = await client.session_tick(LEASE, 1)
    clock.advance(500)
    assert await client.session_tick(LEASE, 1) == first  # the host lost the answer: no new number is used up
    second = await client.session_tick(LEASE, 2)
    assert (second.body.seq, second.body.served_ms) == (2, 1000)
    for bad in (1, 4, 0):  # no longer the last tick, a skipped number, never a tick
        with pytest.raises(AgentError) as info:
            await client.session_tick(LEASE, bad)
        assert info.value.code == ERR_BAD_ARGS
    assert (await client.session_end(LEASE)).body.seq == 3


async def test_receipts_are_signed_by_k_id(client: AgentClient, clock: ManualClock) -> None:
    identity = await client.enroll(HOTKEY)
    spki = leaf_spki(identity.identity_chain)
    receipts = [(await client.session_start(LEASE, GATEWAY_NONCE, HOTKEY)).receipt]
    for seq in range(1, 4):
        clock.advance(500)
        receipts.append(await client.session_tick(LEASE, seq))
    receipts.append(await client.session_end(LEASE))
    from spare.protocol.common import b64d

    for receipt in receipts:
        assert p256.verify(spki, receipt_preimage(receipt.body), b64d(receipt.sig))
    ledger = pytest.importorskip("spare.ledger.receipts")
    ctx = ledger.ReceiptContext(lease_id=LEASE, device_pub=identity.device_pub, miner_hotkey=HOTKEY,
                                gateway_nonce=GATEWAY_NONCE, start_ms=NOW_MS, end_ms=clock.wall)
    verdict = ledger.verify_receipts(receipts, spki, ctx, receipt_interval_ms=500, tolerance_ms=500)
    assert verdict.ok, verdict.reasons
    assert verdict.last_valid_served_ms == 1500


async def test_receipt_clock_is_skewed_and_monotonic(rig: Rig, clock: ManualClock) -> None:
    agent = rig.agent(SimPhoneSpec(index=0, clock_skew_ms=-4000))
    client = rig.client(agent)
    await client.enroll(HOTKEY)
    start = (await client.session_start(LEASE, GATEWAY_NONCE, HOTKEY)).receipt
    assert start.body.t_ms == NOW_MS - 4000
    clock.mono += 1000  # wall clock stepped backwards relative to the monotonic clock
    clock.wall -= 60_000
    tick = await client.session_tick(LEASE, 1)
    assert tick.body.served_ms == 1000
    assert tick.body.t_ms >= start.body.t_ms + tick.body.served_ms


async def test_status_and_policy_apply(client: AgentClient) -> None:
    status = await client.status()
    assert 60 <= (status.battery_pct or 0) < 100 and status.charging
    assert await client.policy_apply()


async def test_session_fail_rate_one_fails_every_start(rig: Rig) -> None:
    client = rig.client(rig.agent(SimPhoneSpec(index=0, session_fail_rate=1.0)))
    await client.enroll(HOTKEY)
    for _ in range(3):
        with pytest.raises(AgentError) as info:
            await client.session_start(LEASE, GATEWAY_NONCE, HOTKEY)
        assert info.value.code == ERR_INTERNAL
    assert (await client.status()).open_lease_id is None


async def test_nonce_drop_rate_one_never_answers(rig: Rig) -> None:
    client = rig.client(rig.agent(SimPhoneSpec(index=0, nonce_drop_rate=1.0)), timeout_s=0.2)
    await client.enroll(HOTKEY)
    with pytest.raises(AgentTimeoutError):
        await client.sign_nonce(NONCE, VALIDATOR)
    assert (await client.status()).boot_id  # the connection stays usable


# ---------------------------------------------------------------------------------------------- framing


async def raw_exchange(agent: SimAgent, lines: list[bytes]) -> list[dict[str, object]]:
    reader, writer = agent.connect()
    for line in lines:
        writer.write(line)
    responses = []
    for _ in lines:
        responses.append(json.loads(await asyncio.wait_for(reader.readline(), 5)))
    writer.close()
    return responses


@pytest.mark.parametrize(("line", "error"), [
    (b'{"id": 1, "op": "reboot"}\n', ERR_UNSUPPORTED),
    (b'{"id": 1, "op": 7}\n', ERR_BAD_ARGS),
    (b'{"id": 1, "op": "status", "args": []}\n', ERR_BAD_ARGS),
    (b'{"id": 1, "op": "status", "token": "x"}\n', ERR_BAD_ARGS),
])
async def test_error_responses_carry_the_id(rig: Rig, line: bytes, error: str) -> None:
    [response] = await raw_exchange(rig.agent(), [line])
    assert response == {"id": 1, "ok": False, "result": response["result"], "error": error}
    assert isinstance(response["result"], dict) and response["result"]["detail"]


@pytest.mark.parametrize("line", [b"not json\n", b"[1, 2]\n", b'{"op": "status"}\n', b'{"id": -1, "op": "status"}\n',
                                  b'{"id": true, "op": "status"}\n', b'{"id": 1.5, "op": "status"}\n'])
async def test_requests_without_a_usable_id_close_the_connection(rig: Rig, line: bytes) -> None:
    reader, writer = rig.agent().connect()
    writer.write(line)
    assert await asyncio.wait_for(reader.read(), 5) == b""


async def test_pipelined_requests_are_all_answered(rig: Rig) -> None:
    agent = rig.agent()
    client = rig.client(agent)
    await client.enroll(HOTKEY)
    results = await asyncio.gather(client.serial_attest(ANCHOR_HASH, HOTKEY),
                                   *(client.sign_nonce(f"{i:064x}", VALIDATOR) for i in range(20)), client.status())
    assert len(results) == 22


async def test_tcp_server_speaks_the_same_protocol(rig: Rig) -> None:
    agent = rig.agent()
    server = await agent.serve_tcp()
    try:
        port = server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        client = AgentClient(reader, writer)
        client.start()
        assert (await client.hello()).boot_id == agent.boot_id
        await client.close()
    finally:
        server.close()
        await server.wait_closed()


async def test_tcp_server_refuses_non_loopback(rig: Rig) -> None:
    from spare.phones.sim import SimAgentError

    with pytest.raises(SimAgentError):
        await rig.agent().serve_tcp("0.0.0.0")  # noqa: S104 - asserting the refusal


# ---------------------------------------------------------------------------------------------- attestation


async def test_honest_chains_verify(rig: Rig, ca: SimCA) -> None:
    agent = rig.agent()
    verdict = await bundle_verdict(rig.client(agent), ca)
    assert verdict.ok, verdict.reasons
    assert verdict.facts.model == "Pixel 8a" and verdict.facts.android_release == "16"
    assert verdict.facts.os_patch_level == 202611 and verdict.facts.security_level is SecurityLevel.TEE
    assert "sim_root" in verdict.flags
    assert verdict.device_id is not None


@pytest.mark.parametrize(("knobs", "reason"), [
    ({"root": "untrusted"}, RejectReason.UNTRUSTED_ROOT),
    ({"security_level": SecurityLevel.SOFTWARE}, RejectReason.SECURITY_LEVEL),
    ({"locked": False}, RejectReason.NOT_LOCKED),
    ({"verified_boot": False}, RejectReason.NOT_VERIFIED_BOOT),
    ({"patch_level": 202001}, RejectReason.PATCH_AGE),
    ({"id_attestation": False}, RejectReason.ID_FIELDS),
])
async def test_negative_knobs_are_rejected(rig: Rig, ca: SimCA, knobs: dict[str, object], reason: RejectReason
                                           ) -> None:
    verdict = await bundle_verdict(rig.client(rig.agent(SimPhoneSpec(index=0, **knobs))), ca)  # type: ignore[arg-type]
    assert not verdict.ok
    assert reason in verdict.reasons
    assert verdict.device_id is None


async def test_strongbox_phone_verifies(rig: Rig, ca: SimCA) -> None:
    spec = SimPhoneSpec(index=0, security_level=SecurityLevel.STRONGBOX)
    verdict = await bundle_verdict(rig.client(rig.agent(spec)), ca)
    assert verdict.ok, verdict.reasons
    assert verdict.facts.security_level is SecurityLevel.STRONGBOX


async def test_clones_share_a_device_id_but_not_a_device_pub(rig: Rig, ca: SimCA) -> None:
    a = await bundle_verdict(rig.client(rig.agent(SimPhoneSpec(index=0, seed=1, serial="CLONE00001"))), ca)
    b = await bundle_verdict(rig.client(rig.agent(SimPhoneSpec(index=4, seed=9, serial="CLONE00001"))), ca,
                             hotkey=OTHER_HOTKEY)
    other = await bundle_verdict(rig.client(rig.agent(SimPhoneSpec(index=5, seed=9))), ca)
    assert a.ok and b.ok and other.ok
    assert a.device_id == b.device_id != other.device_id
    assert a.device_pub != b.device_pub


async def test_identity_chain_binds_the_enrollment_hotkey(client: AgentClient, ca: SimCA) -> None:
    from spare.attestation.bundle import verify_identity_chain

    identity = await client.enroll(HOTKEY)
    config = verifier(ca)
    assert verify_identity_chain(identity.identity_chain, miner_hotkey=HOTKEY, config=config).ok
    wrong = verify_identity_chain(identity.identity_chain, miner_hotkey=OTHER_HOTKEY, config=config)
    assert RejectReason.CHALLENGE in wrong.reasons
    assert enroll_challenge(HOTKEY) != enroll_challenge(OTHER_HOTKEY)


# ---------------------------------------------------------------------------------------------- persistence


async def test_k_id_survives_restarts(rig: Rig, tmp_path: Path) -> None:
    first = rig.agent(state_dir=tmp_path)
    enrolled = await rig.client(first).enroll(HOTKEY)
    assert stat.S_IMODE(os.stat(tmp_path / KEY_FILE).st_mode) == 0o600
    assert first.serial not in (tmp_path / IDENTITY_FILE).read_text()
    second = rig.agent(state_dir=tmp_path)
    assert second.device_pub == enrolled.device_pub
    client = rig.client(second)
    assert await client.identity() == enrolled
    signature = await client.sign_nonce(NONCE, VALIDATOR)
    assert verify_nonce_signature(leaf_spki(enrolled.identity_chain), NONCE, VALIDATOR, enrolled.device_pub, signature)


async def test_forced_reenrollment_is_persisted(rig: Rig, tmp_path: Path) -> None:
    client = rig.client(rig.agent(state_dir=tmp_path))
    await client.enroll(HOTKEY)
    forced = await client.enroll(HOTKEY, force=True)
    assert rig.agent(state_dir=tmp_path).device_pub == forced.device_pub


async def test_state_dir_of_another_phone_is_refused(rig: Rig, tmp_path: Path) -> None:
    await rig.client(rig.agent(state_dir=tmp_path)).enroll(HOTKEY)
    with pytest.raises(KeyStoreError):
        rig.agent(SimPhoneSpec(index=0, model="Pixel 9"), state_dir=tmp_path)
    with pytest.raises(KeyStoreError):
        rig.agent(SimPhoneSpec(index=1), state_dir=tmp_path)  # another derived serial


async def test_corrupt_state_is_refused(rig: Rig, tmp_path: Path) -> None:
    await rig.client(rig.agent(state_dir=tmp_path)).enroll(HOTKEY)
    (tmp_path / IDENTITY_FILE).write_text("{not json")
    with pytest.raises(KeyStoreError):
        rig.agent(state_dir=tmp_path)


# ---------------------------------------------------------------------------------------------- reboots


async def test_reboot_loses_the_session_and_drops_connections(rig: Rig) -> None:
    agent = rig.agent()
    client = rig.client(agent)
    identity = await client.enroll(HOTKEY)
    await client.session_start(LEASE, GATEWAY_NONCE, HOTKEY)
    boot = agent.boot_id
    agent.reboot()
    assert agent.boot_id != boot and agent.boots == 2 and agent.open_lease_id is None
    with pytest.raises(AgentConnectionError):
        await client.status()
    fresh = rig.client(agent)
    status = await fresh.status()
    assert (status.boot_id, status.open_lease_id, status.current_user) == (agent.boot_id, None, 0)
    with pytest.raises(AgentError) as info:
        await fresh.session_tick(LEASE, 1)
    assert info.value.code == ERR_NO_SESSION
    assert (await fresh.identity()).device_pub == identity.device_pub
    assert (await fresh.session_start(LEASE, GATEWAY_NONCE, HOTKEY)).receipt.body.seq == 0


async def test_reboot_timer(rig: Rig) -> None:
    agent = rig.agent(SimPhoneSpec(index=0, reboot_every_s=0.05))
    rig.client(agent)
    await asyncio.sleep(0.3)
    assert agent.boots >= 3


# ---------------------------------------------------------------------------------------------- determinism


def test_derived_serials() -> None:
    serial = derive_serial(SimPhoneSpec(index=2, seed=7))
    assert serial == derive_serial(SimPhoneSpec(index=2, seed=7))
    assert len(serial) == 16 and serial.startswith("SIM")
    assert serial != derive_serial(SimPhoneSpec(index=3, seed=7)) != derive_serial(SimPhoneSpec(index=2, seed=8))
    assert derive_serial(SimPhoneSpec(index=2, seed=7, serial="ABC123")) == "ABC123"


@given(st.integers(0, 2**32), st.integers(0, 10_000))
def test_derived_serials_are_well_formed(seed: int, index: int) -> None:
    serial = derive_serial(SimPhoneSpec(index=index, seed=seed))
    assert len(serial) == 16 and serial[3:].isalnum() and serial[3:] == serial[3:].upper()


async def outcomes(rig: Rig, spec: SimPhoneSpec, starts: int) -> list[bool]:
    client = rig.client(rig.agent(spec))
    await client.enroll(HOTKEY)
    out = []
    for i in range(starts):
        lease = f"ls_{i:024x}"
        try:
            await client.session_start(lease, GATEWAY_NONCE, HOTKEY)
        except AgentError as exc:
            assert exc.code == ERR_INTERNAL
            out.append(False)
            continue
        await client.session_end(lease)
        out.append(True)
    return out


async def test_session_failures_follow_the_seed(rig: Rig) -> None:
    spec = SimPhoneSpec(index=0, seed=11, session_fail_rate=0.3)
    first = await outcomes(rig, spec, 60)
    assert first == await outcomes(rig, spec, 60)
    assert first != await outcomes(rig, SimPhoneSpec(index=0, seed=12, session_fail_rate=0.3), 60)
    assert 5 <= first.count(False) <= 35


async def test_nonce_drops_follow_the_seed(rig: Rig) -> None:
    async def pattern(seed: int) -> list[bool]:
        client = rig.client(rig.agent(SimPhoneSpec(index=0, seed=seed, nonce_drop_rate=0.5)), timeout_s=0.05)
        await client.enroll(HOTKEY)
        answered = await asyncio.gather(*(client.sign_nonce(f"{i:064x}", VALIDATOR) for i in range(16)),
                                        return_exceptions=True)
        return [not isinstance(a, AgentTimeoutError) for a in answered]

    first = await pattern(3)
    assert first == await pattern(3)
    assert any(first) and not all(first)


async def test_battery_and_screen_follow_the_seed(rig: Rig) -> None:
    a, b = rig.agent(SimPhoneSpec(index=0, seed=5)), rig.agent(SimPhoneSpec(index=0, seed=5))
    status_a, status_b = await rig.client(a).status(), await rig.client(b).status()
    assert status_a.battery_pct == status_b.battery_pct
    assert a.screen.image().tobytes() == b.screen.image().tobytes()


@settings(max_examples=25, deadline=None)
@given(st.lists(st.integers(0, 5_000), min_size=1, max_size=8), st.integers(-10_000, 10_000))
def test_receipt_sequencing_property(steps: list[int], skew: int) -> None:
    """served_ms and t_ms never decrease, seq is contiguous and served <= t - start.t, whatever the clocks do."""

    async def run() -> None:
        ca = SimCA.from_seed(b"spare-sim-agent-tests")
        clock = ManualClock()
        agent = SimAgent(SimPhoneSpec(index=0, clock_skew_ms=skew), ca, clock=clock)
        client = AgentClient(*agent.connect())
        client.start()
        try:
            await client.enroll(HOTKEY)
            receipts = [(await client.session_start(LEASE, GATEWAY_NONCE, HOTKEY)).receipt]
            for i, step in enumerate(steps):
                clock.mono += step
                clock.wall += step if i % 2 else -step  # a wall clock that jumps around
                receipts.append(await client.session_tick(LEASE, i + 1))
            receipts.append(await client.session_end(LEASE))
        finally:
            await client.close()
            await agent.aclose()
        start = receipts[0].body
        for seq, (prev, cur) in enumerate(zip(receipts, receipts[1:], strict=False), start=1):
            assert cur.body.seq == seq
            assert cur.body.served_ms >= prev.body.served_ms and cur.body.t_ms >= prev.body.t_ms
            assert cur.body.served_ms <= cur.body.t_ms - start.t_ms
        assert receipts[-1].body.served_ms == sum(steps)

    asyncio.run(run())
