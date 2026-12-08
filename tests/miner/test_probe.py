"""Probe links: validators found on the metagraph get Hello, bundles and nonce answers directly."""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import logging
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from websockets.asyncio.server import ServerConnection
from websockets.exceptions import ConnectionClosed

from spare.attestation.bundle import verify_nonce_signature
from spare.chain.adapter import MetagraphView, NeuronView
from spare.chain.fake import FakeChain, wall_clock_ms
from spare.chain.keys import KeyBundle
from spare.miner.host import MinerHost
from spare.miner.probe_client import probe_url, validators_from_metagraph
from spare.protocol.common import b64d, new_nonce_hex
from spare.protocol.hub import BundlePush, NonceSigned, Ping, Pong, ReceiptPush, SignNonce

from .helpers import (
    MINER,
    STRANGER,
    VALIDATOR_A,
    VALIDATOR_B,
    FakeGateway,
    FakeValidator,
    make_host,
    sim_phones,
    timing,
    until,
)

Net = tuple[FakeChain, int]


def spki(host: MinerHost, device_pub: str) -> bytes:
    phone = host.fleet.by_pub(device_pub)
    assert phone is not None
    leaf = x509.load_der_x509_certificate(phone.identity_chain[0])
    return leaf.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


async def test_probe_links_to_two_validators(tmp_path: Path, net: Net, gateway: FakeGateway,
                                             validators: tuple[FakeValidator, FakeValidator]) -> None:
    chain, netuid = net
    for validator in validators:
        result = await chain.serve_endpoint(netuid, "127.0.0.1", validator.port, validator.identity)
        assert result.success
    host = make_host(tmp_path / "miner", chain, netuid, gateway.url, sim_phones(None, 2), discover_validators=True)
    await host.start()
    try:
        pubs = {p.device_pub for p in host.fleet.ready()}
        for validator in validators:
            hello = await validator.wait_hellos(1)
            assert hello.miner_hotkey == MINER.hotkey_ss58 and {d.device_pub for d in hello.devices} == pubs
            assert hello.open_leases == []
            assert validator.received.callers == [MINER.hotkey_ss58]
            pushes = await validator.wait_for(BundlePush, count=2, within=20)
            assert {p.bundle.device_pub for p in pushes} >= pubs
        await until(lambda: len(host.probes.links) == 2 and all(link.connected for link in host.probes.links))

        a, b = validators
        device = sorted(pubs)[0]
        nonce = new_nonce_hex()
        await a.send(SignNonce(req_id="1", device_pub=device, nonce=nonce, validator_hotkey=VALIDATOR_A.hotkey_ss58))
        await a.send(SignNonce(req_id="2", device_pub=device, nonce=nonce, validator_hotkey=VALIDATOR_B.hotkey_ss58))
        answers = {m.req_id: m for m in await a.wait_for(NonceSigned, count=2)}
        assert answers["1"].signature is not None
        assert verify_nonce_signature(spki(host, device), nonce, VALIDATOR_A.hotkey_ss58, device,
                                      b64d(answers["1"].signature))
        assert answers["2"].signature is None and "own hotkey" in (answers["2"].error or "")

        await b.send(Ping(t_ms=wall_clock_ms()))
        (pong,) = await b.wait_for(Pong)
        assert pong.echo_t_ms > 0

        # a dropped probe link comes back on its own
        await b.drop()
        await b.wait_hellos(2)
        status = {s.name: s for s in host.probes.statuses()}
        assert all(s.peer_hotkey in (VALIDATOR_A.hotkey_ss58, VALIDATOR_B.hotkey_ss58) for s in status.values())
    finally:
        await host.stop()


@pytest.mark.parametrize(("forgery", "error"), [("hotkey", "another hotkey"), ("signature", "not signed")])
async def test_a_validator_that_does_not_prove_its_hotkey_gets_nothing(
        tmp_path: Path, net: Net, gateway: FakeGateway, validators: tuple[FakeValidator, FakeValidator],
        forgery: str, error: str) -> None:
    """Probe links run over plain ws:// to an axon: whoever answers there must sign the welcome for this connection
    with the validator's hotkey before the host sends Hello (the phones) or bundles (their serial chains)."""
    chain, netuid = net
    a, b = validators
    if forgery == "hotkey":
        a.welcome_hotkey = VALIDATOR_B.hotkey_ss58
    else:
        a.welcome_signer = STRANGER  # an on-path impostor holds no validator key
    static = {VALIDATOR_A.hotkey_ss58: f"ws://127.0.0.1:{a.port}", VALIDATOR_B.hotkey_ss58: f"127.0.0.1:{b.port}"}
    host = make_host(tmp_path / "miner", chain, netuid, gateway.url, sim_phones(None, 1), static_validators=static)
    await host.start()
    try:
        await b.wait_hellos(1)
        await b.wait_for(BundlePush)
        await until(lambda: a.conn_no >= 2)  # the host keeps trying (with backoff) ...
        link_a = next(link for link in host.probes.links if link.target.hotkey == VALIDATOR_A.hotkey_ss58)
        await until(lambda: error in (link_a.status().last_error or ""))
        assert not link_a.connected
        assert a.received.hellos == [] and a.received.messages == []  # ... but never says anything
    finally:
        await host.stop()


async def test_bundles_stay_off_plaintext_links_when_configured(tmp_path: Path, net: Net, gateway: FakeGateway,
                                                                validators: tuple[FakeValidator, FakeValidator]
                                                                ) -> None:
    chain, netuid = net
    a, _ = validators
    host = make_host(tmp_path / "miner", chain, netuid, gateway.url, sim_phones(None, 1), plaintext_bundles=False,
                     static_validators={VALIDATOR_A.hotkey_ss58: f"ws://127.0.0.1:{a.port}"})
    await host.start()
    try:
        await a.wait_hellos(1)
        await host.attestor.wait_period(host.attestor.period or 0, 20)
        assert host.attestor.bundles()
        await until(lambda: all(link.connected for link in host.probes.links))
        await host.broadcast(BundlePush(bundle=host.attestor.bundles()[0]))
        await a.send(Ping(t_ms=wall_clock_ms()))
        await a.wait_for(Pong)  # everything the host sent before the pong has arrived
        assert a.of_type(BundlePush) == [] and gateway.bundles() == []  # both links are ws:// here
    finally:
        await host.stop()


class FloodingValidator(FakeValidator):
    """Greets correctly, reads Hello, then sends ``count`` SignNonce for one phone on every connection and never
    reads again."""

    def __init__(self, identity: KeyBundle, *, netuid: int, count: int) -> None:
        super().__init__(identity, netuid=netuid)
        self.count = count
        self.sent = 0

    async def _handler(self, ws: ServerConnection) -> None:
        self.conn_no += 1
        hello = await self.handshake(ws)
        self.received.hellos.append(hello)
        # Serialized once: the flooder shares the test's event loop with the host, and should cost it little.
        request = SignNonce(req_id="flood", device_pub=hello.devices[0].device_pub, nonce=new_nonce_hex(),
                            validator_hotkey=self.hotkey).model_dump_json()
        with contextlib.suppress(ConnectionClosed):
            for _ in range(self.count):
                await ws.send(request)
                self.sent += 1
            await asyncio.sleep(3600)  # never read: the host's answers back up


class NonceLines(logging.Handler):
    """Counts the INFO and louder log lines about nonces."""

    def __init__(self) -> None:
        super().__init__(logging.INFO)
        self.lines = 0

    def emit(self, record: logging.LogRecord) -> None:
        if str(getattr(record, "event", "")).startswith("nonce"):
            self.lines += 1


async def test_a_validator_flooding_sign_nonce_costs_the_host_little(tmp_path: Path, net: Net) -> None:
    """INC-SEC-6: a validator sends 20 000 SignNonce for one phone and stops reading. The host refuses them inline
    (no task each, at most one signing task per phone), logs one line instead of one per message, closes the link
    once the refusals pass the flood limit, and redials it ever more slowly; the hub's receipts keep their pace."""
    chain, netuid = net
    slow = timing(receipt_interval_s=0.5)  # the flooder runs in this process: leave room for its own sends
    gateway = FakeGateway(timing_=slow, netuid=netuid)
    await gateway.start()
    validator = FloodingValidator(VALIDATOR_A, netuid=netuid, count=20_000)
    await validator.start()
    lines = NonceLines()
    miner_log = logging.getLogger("spare.miner")
    miner_log.addHandler(lines)
    level = miner_log.level
    miner_log.setLevel(logging.INFO)
    host = make_host(tmp_path / "miner", chain, netuid, gateway.url, sim_phones(None, 2), timing=slow,
                     static_validators={VALIDATOR_A.hotkey_ss58: f"ws://127.0.0.1:{validator.port}"})
    await host.start()
    try:
        await host.hub.wait_connected(10)
        start = await gateway.start_lease(host.fleet.ready()[1].device_pub or "")
        await gateway.wait_for(ReceiptPush, lambda m: m.lease_id == start.lease_id)
        await until(lambda: bool(host.probes.links))
        (link,) = host.probes.links
        most_tasks, errors = 0, set()
        loop = asyncio.get_running_loop()
        watch_until = loop.time() + 4.0  # the flooder floods every connection, the lease ticks meanwhile
        async with asyncio.timeout(20):
            while validator.conn_no < 3 or loop.time() < watch_until:
                most_tasks = max(most_tasks, len(link._handlers))
                errors.add((link.status().last_error or "").split(":")[0])
                await asyncio.sleep(0.02)
        assert "LinkFlooded" in errors  # closed, again and again
        assert link._backoff.attempt >= 2  # a flooded session does not reset the reconnect backoff
        assert most_tasks <= len(host.fleet.phones) + 1
        assert lines.lines <= 5
        receipts = [m.receipt.body.t_ms for m in gateway.receipts(start.lease_id)]
        interval_ms = host.sessions.receipt_interval_s * 1000
        assert len(receipts) >= 5 and max(b - a for a, b in itertools.pairwise(receipts)) <= 1.5 * interval_ms
    finally:
        miner_log.removeHandler(lines)
        miner_log.setLevel(level)
        await host.stop()
        await validator.stop()
        await gateway.stop()


def test_probe_url_and_discovery() -> None:
    assert probe_url("1.2.3.4:8720") == "ws://1.2.3.4:8720/v1/probe"
    assert probe_url("[::1]:8720") == "ws://[::1]:8720/v1/probe"
    assert probe_url("ws://h:1") == "ws://h:1/v1/probe"
    assert probe_url("wss://h:1/custom") == "wss://h:1/custom"
    assert probe_url("https://h") == "wss://h/v1/probe"

    def neuron(uid: int, hotkey: str, permit: bool, axon: str | None) -> NeuronView:
        return NeuronView(uid=uid, hotkey=hotkey, coldkey="c", validator_permit=permit, stake_rao=1, incentive=0.0,
                          emission_alpha_rao=0, last_update=0, axon=axon)

    meta = MetagraphView(netuid=2, block=1, owner_hotkey="o", owner_coldkey="o", tempo=5, alpha_price_rao=1,
                         neurons=(neuron(0, "v1", True, "1.1.1.1:1"), neuron(1, "v2", True, None),
                                  neuron(2, "m", False, "2.2.2.2:2"), neuron(3, "me", True, "3.3.3.3:3")))
    targets = validators_from_metagraph(meta, own_hotkey="me")
    assert list(targets) == ["v1"] and targets["v1"].url == "ws://1.1.1.1:1/v1/probe"
