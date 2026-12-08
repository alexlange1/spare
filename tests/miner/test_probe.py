"""Probe links: validators found on the metagraph get Hello, bundles and nonce answers directly."""

from __future__ import annotations

from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from spare.attestation.bundle import verify_nonce_signature
from spare.chain.adapter import MetagraphView, NeuronView
from spare.chain.fake import FakeChain, wall_clock_ms
from spare.miner.host import MinerHost
from spare.miner.probe_client import probe_url, validators_from_metagraph
from spare.protocol.common import b64d, new_nonce_hex
from spare.protocol.hub import BundlePush, NonceSigned, Ping, Pong, SignNonce

from .helpers import (
    MINER,
    STRANGER,
    VALIDATOR_A,
    VALIDATOR_B,
    FakeGateway,
    FakeValidator,
    make_host,
    sim_phones,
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
