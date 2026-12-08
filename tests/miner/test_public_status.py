"""The public btauth fallback endpoint, the status server and the CLI helpers."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr, TypeAdapter

from spare.attestation.bundle import verify_nonce_signature
from spare.chain.fake import FakeChain
from spare.config import MinerConfig, Network, Settings, SimPhoneSpec, load_settings
from spare.miner.attest import Attestor
from spare.miner.fleet import Fleet
from spare.miner.main import ConfigError, apply_cli, build_transports, host_options, load_signer, parse_validators
from spare.miner.public_api import PermitCache, advertised_endpoint, create_public_app
from spare.miner.store import MinerStore
from spare.net.btauth import BtAuth
from spare.protocol.attest import AttestationBundle, NonceRequest, NonceResponse
from spare.protocol.common import b64d, new_nonce_hex
from spare.protocol.hub import NONCES_PER_PROBE_INTERVAL

from .helpers import (
    HOST_INFO,
    MINER,
    STRANGER,
    VALIDATOR_A,
    VALIDATOR_B,
    FakeGateway,
    make_host,
    sim_phones,
    until,
)

Net = tuple[FakeChain, int]
APB = 20


@pytest.fixture
async def public(tmp_path: Path, net: Net) -> AsyncIterator[tuple[httpx.AsyncClient, Fleet, Attestor]]:
    chain, netuid = net
    fleet = Fleet(sim_phones(None, 1), miner_hotkey=MINER.hotkey_ss58, host=HOST_INFO)
    await fleet.start()

    async def publish(bundle: AttestationBundle) -> None:
        return None

    async with MinerStore(tmp_path / "s.sqlite3") as store:
        attestor = Attestor(chain, fleet, store, signer=MINER, netuid=netuid, attest_period_blocks=APB,
                            publish=publish)
        await attestor.run_period(await chain.current_block() // APB)
        app = create_public_app(miner_hotkey=MINER.hotkey_ss58, fleet=fleet, bundles=attestor.bundles,
                                permits=PermitCache(chain, netuid, extra=[VALIDATOR_B.hotkey_ss58]))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://miner") as client:
            yield client, fleet, attestor
    await fleet.close()


def auth(signer: object = VALIDATOR_A) -> BtAuth:
    return BtAuth(signer, MINER.hotkey_ss58)  # type: ignore[arg-type]


async def test_public_bundles_need_a_permit(public: tuple[httpx.AsyncClient, Fleet, Attestor]) -> None:
    client, fleet, attestor = public
    response = await client.get("/v1/bundles", auth=auth())
    assert response.status_code == 200
    bundles = TypeAdapter(list[AttestationBundle]).validate_python(response.json())
    assert bundles == attestor.bundles() and len(bundles) == 1
    assert (await client.get("/v1/bundles")).status_code == 401
    assert (await client.get("/v1/bundles", auth=auth(STRANGER))).status_code == 403
    assert (await client.get("/v1/bundles", auth=auth(VALIDATOR_B))).status_code == 200  # static allow list
    wrong_receiver = BtAuth(VALIDATOR_A, VALIDATOR_B.hotkey_ss58)
    assert (await client.get("/v1/bundles", auth=wrong_receiver)).status_code == 401


async def test_public_nonce(public: tuple[httpx.AsyncClient, Fleet, Attestor]) -> None:
    client, fleet, _ = public
    phone = fleet.phones[0]
    assert phone.device_pub is not None
    nonce = new_nonce_hex()
    req = NonceRequest(device_pub=phone.device_pub, nonce=nonce, validator_hotkey=VALIDATOR_A.hotkey_ss58)
    response = await client.post("/v1/nonce", content=req.model_dump_json(), auth=auth(),
                                 headers={"content-type": "application/json"})
    assert response.status_code == 200, response.text
    answer = NonceResponse.model_validate(response.json())
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    spki = x509.load_der_x509_certificate(phone.identity_chain[0]).public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    assert verify_nonce_signature(spki, nonce, VALIDATOR_A.hotkey_ss58, phone.device_pub, b64d(answer.signature))

    other = req.model_copy(update={"validator_hotkey": VALIDATOR_B.hotkey_ss58})
    response = await client.post("/v1/nonce", content=other.model_dump_json(), auth=auth(),
                                 headers={"content-type": "application/json"})
    assert response.status_code == 403
    unknown = req.model_copy(update={"device_pub": "ef" * 32})
    response = await client.post("/v1/nonce", content=unknown.model_dump_json(), auth=auth(),
                                 headers={"content-type": "application/json"})
    assert response.status_code == 404


async def test_public_nonces_are_budgeted_and_bodies_capped(net: Net) -> None:
    """SEC-6: a validator beyond its nonce budget for a phone gets 429 without the phone being asked. SEC-2: a body
    over 4 KiB is refused (413) before it is read in full, parsed or authenticated."""
    chain, netuid = net
    fleet = Fleet(sim_phones(None, 1), miner_hotkey=MINER.hotkey_ss58, host=HOST_INFO, probe_interval_s=600)
    await fleet.start()
    try:
        app = create_public_app(miner_hotkey=MINER.hotkey_ss58, fleet=fleet, bundles=None,
                                permits=PermitCache(chain, netuid))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://miner") as client:
            pub = fleet.phones[0].device_pub
            assert pub is not None
            codes = []
            for _ in range(10):
                req = NonceRequest(device_pub=pub, nonce=new_nonce_hex(), validator_hotkey=VALIDATOR_A.hotkey_ss58)
                response = await client.post("/v1/nonce", content=req.model_dump_json(), auth=auth(),
                                             headers={"content-type": "application/json"})
                codes.append(response.status_code)
            assert codes == [200] * NONCES_PER_PROBE_INTERVAL + [429] * (10 - NONCES_PER_PROBE_INTERVAL)
            big = b'{"pad": "' + b"x" * 8192 + b'"}'
            response = await client.post("/v1/nonce", content=big, headers={"content-type": "application/json"})
            assert response.status_code == 413  # not 401 or 422: refused before anything looked at it
            assert (await client.get("/v1/bundles", auth=auth())).status_code == 404  # plaintext_bundles off
    finally:
        await fleet.close()


async def test_public_requests_in_flight_are_bounded(net: Net) -> None:
    """INC-SEC-6: beyond max_concurrent requests at once the public endpoint answers 503 at once, before it reads the
    body or checks the signature, and serves again once the requests in flight are done."""
    chain, netuid = net
    (inner,) = sim_phones(None, 1)
    fleet = Fleet([inner], miner_hotkey=MINER.hotkey_ss58, host=HOST_INFO, probe_interval_s=600)
    await fleet.start()
    signing, release = asyncio.Event(), asyncio.Event()
    original = inner.sign_nonce

    async def slow(nonce_hex: str, validator_hotkey: str) -> bytes:
        signing.set()
        await release.wait()
        return await original(nonce_hex, validator_hotkey)

    inner.sign_nonce = slow  # type: ignore[method-assign]
    try:
        app = create_public_app(miner_hotkey=MINER.hotkey_ss58, fleet=fleet, bundles=None,
                                permits=PermitCache(chain, netuid), max_concurrent=1)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://miner") as client:
            pub = fleet.phones[0].device_pub
            assert pub is not None

            async def ask() -> httpx.Response:
                req = NonceRequest(device_pub=pub, nonce=new_nonce_hex(), validator_hotkey=VALIDATOR_A.hotkey_ss58)
                return await client.post("/v1/nonce", content=req.model_dump_json(), auth=auth(),
                                         headers={"content-type": "application/json"})

            first = asyncio.create_task(ask())
            await signing.wait()
            refused = await client.post("/v1/nonce", content=b"{}", headers={"content-type": "application/json"})
            assert refused.status_code == 503  # not 401: turned away before the signature was looked at
            release.set()
            assert (await first).status_code == 200
            assert (await ask()).status_code == 200
    finally:
        await fleet.close()


async def test_host_serves_status_and_advertises_public_endpoint(tmp_path: Path, net: Net,
                                                                 gateway: FakeGateway) -> None:
    chain, netuid = net
    host = make_host(tmp_path / "miner", chain, netuid, gateway.url, sim_phones(tmp_path / "phones", 2),
                     status_listen="127.0.0.1:0", public_listen="127.0.0.1:0",
                     metrics_token=SecretStr("miner-metrics-token"))
    await host.start()
    try:
        await host.hub.wait_connected(10)
        assert host.status_server is not None and host.public_server is not None
        port = host.public_server.port

        async def advertised() -> str | None:
            meta = await chain.metagraph(netuid)
            neuron = meta.by_hotkey(MINER.hotkey_ss58)
            return neuron.axon if neuron else None

        axon = None
        for _ in range(100):
            axon = await advertised()
            if axon:
                break
            await chain.wait_for_block(await chain.current_block() + 1, 5)
        assert axon == f"127.0.0.1:{port}"

        await host.attestor.wait_period(await chain.current_block() // APB, 20)
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}") as client:
            response = await client.get("/v1/bundles", auth=auth())
            assert response.status_code == 200 and len(response.json()) == 2

        base = f"http://127.0.0.1:{host.status_server.port}"
        async with httpx.AsyncClient(base_url=base) as client:
            assert (await client.get("/healthz")).status_code == 200
            ready = await client.get("/readyz")
            assert ready.status_code == 200 and ready.json()["checks"] == {"chain": True, "hub": True, "phones": True,
                                                                          "attest": True}
            status = (await client.get("/v1/status")).json()
            assert status["miner_hotkey"] == MINER.hotkey_ss58 and len(status["phones"]) == 2
            assert status["links"][0]["name"] == "hub" and status["links"][0]["state"] == "connected"
            text = json.dumps(status)
            for phone in host.fleet.phones:
                assert phone.transport.transport_id not in text  # type: ignore[attr-defined]
                assert phone.transport.agent.serial not in text  # type: ignore[attr-defined]
            assert (await client.get("/metrics")).status_code == 401  # G.1: the metrics token is required
            metrics = (await client.get("/metrics", headers={"Authorization": "Bearer miner-metrics-token"})).text
            assert "spare_miner_bundles_total" in metrics and 'spare_miner_link_up{link="hub"} 1' in metrics

            await gateway.stop()
            await until(lambda: not host.hub.connected)
            ready = await client.get("/readyz")
            assert ready.status_code == 503 and ready.json()["checks"]["hub"] is False
    finally:
        await host.stop()


def test_advertised_endpoint() -> None:
    assert advertised_endpoint("127.0.0.1:8740", None) == ("127.0.0.1", 8740)
    assert advertised_endpoint("0.0.0.0:8740", None) is None  # noqa: S104 - parsing only
    assert advertised_endpoint("0.0.0.0:8740", "http://203.0.113.7:9000") == ("203.0.113.7", 9000)  # noqa: S104
    assert advertised_endpoint("0.0.0.0:8740", "https://203.0.113.7") == ("203.0.113.7", 443)  # noqa: S104
    assert advertised_endpoint("127.0.0.1:1", "http://miner.example:9000") is None


def test_cli_helpers(tmp_path: Path) -> None:
    assert parse_validators(["hk=ws://h:1", " hk2 = 1.2.3.4:5 "]) == {"hk": "ws://h:1", "hk2": "1.2.3.4:5"}
    with pytest.raises(ConfigError):
        parse_validators(["nohotkey"])
    settings = Settings(network=Network.MOCK, miner=MinerConfig(key={"dev_uri": "//Spare/Miner/1"}))  # type: ignore[arg-type]
    signer = load_signer(settings.miner.key, settings)
    assert signer.hotkey_ss58 == MINER.hotkey_ss58 and signer.coldkey is None
    with pytest.raises(ConfigError):
        load_signer(None, settings)
    with pytest.raises(ConfigError):
        build_transports(Settings(network=Network.MOCK), tmp_path)
    with pytest.raises(ConfigError):
        build_transports(Settings(network=Network.MOCK, miner=MinerConfig(phones=["R58N"])), tmp_path)
    sims = build_transports(Settings(network=Network.MOCK, miner=MinerConfig(
        phones=["adb:R58NTEST"], sim_phones=[SimPhoneSpec(index=0)])), tmp_path)
    assert [t.transport_id for t in sims] == ["adb:R58NTEST", "sim:0"]
    with_phone = Settings(network=Network.MOCK, miner=MinerConfig(phones=["adb:R58NTEST"]))
    assert host_options(with_phone, signer, reenroll=["adb:R58NTEST"]).reenroll == {"adb:R58NTEST"}
    assert host_options(with_phone, signer).reenroll == frozenset()
    with pytest.raises(ConfigError, match="not in miner.phones") as refused:
        host_options(with_phone, signer, reenroll=["adb:OTHERSERIAL"])
    assert "OTHERSERIAL" not in str(refused.value)  # serials never reach the logs


def test_validators_come_from_settings_and_the_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)  # no stray .env
    monkeypatch.setenv("SPARE_NETWORK", "mock")
    monkeypatch.setenv("SPARE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SPARE_MINER__KEY__DEV_URI", "//Spare/Miner/1")
    monkeypatch.setenv("SPARE_MINER__VALIDATORS", json.dumps({VALIDATOR_A.hotkey_ss58: "ws://10.0.0.1:8721",
                                                              VALIDATOR_B.hotkey_ss58: "10.0.0.2:8722"}))
    settings = load_settings()
    signer = load_signer(settings.miner.key, settings)
    options = host_options(settings, signer)
    assert dict(options.static_validators) == {VALIDATOR_A.hotkey_ss58: "ws://10.0.0.1:8721",
                                               VALIDATOR_B.hotkey_ss58: "10.0.0.2:8722"}
    assert options.discover_validators and apply_cli(settings) is settings
    cli = apply_cli(settings, [f"{VALIDATOR_B.hotkey_ss58}=wss://v2.example", "hk3=http://10.0.0.3:8723"],
                    no_discover=True)
    options = host_options(cli, signer)
    assert dict(options.static_validators) == {VALIDATOR_A.hotkey_ss58: "ws://10.0.0.1:8721",
                                               VALIDATOR_B.hotkey_ss58: "wss://v2.example",
                                               "hk3": "http://10.0.0.3:8723"}
    assert not options.discover_validators and settings.miner.discover_validators  # the original is unchanged
    monkeypatch.setenv("SPARE_MINER__DISCOVER_VALIDATORS", "false")
    assert not host_options(load_settings(), signer).discover_validators
    assert options.metrics_token is None
    monkeypatch.setenv("SPARE_MINER__METRICS_TOKEN", "miner-metrics-token")
    token = host_options(load_settings(), signer).metrics_token
    assert token is not None and token.get_secret_value() == "miner-metrics-token"
