"""Device ownership and admission bounds at the hub: only an announcement that proves its device_pub claims it.

Squatters (junk chains, copied chains, a restart race), poisoned bundles, a missing status list, OTA updates and
floods of junk must never lock an honest host out, crash the gateway or grow its state.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import threading
import time
from typing import Any

import httpx
import pytest

from spare.attestation import cache as cache_module
from spare.attestation.bundle import IdentityVerdict, verify_nonce_signature
from spare.attestation.status import StatusListClient
from spare.gateway import app as gateway_app
from spare.gateway.hub import HOST_FAULTS
from spare.protocol.attest import AttestationBundle
from spare.protocol.common import b64d, b64e, new_nonce_hex
from spare.protocol.devices import DeviceAnnouncement, SecurityLevel
from spare.protocol.hub import MAX_DEVICES_PER_HOST, BundlePush, DeviceGone, DeviceUpdate, Hello, Welcome, encode_frame
from spare.protocol.status import RejectReason

from .env import ATTEST_PERIOD_BLOCKS, Env, EnvFactory, phone, until
from .host import _GATEWAY_MESSAGE, TestHost
from .test_hub import close_code, closed_lease

JUNK_CHAIN = [b64e(b"junk certificate 0"), b64e(b"junk certificate 1")]
EC_PUBLIC_KEY = bytes.fromhex("06072a8648ce3d0201")
UNRELATED_REVOCATION = b'{"entries": {"5ca1ab1e": {"status": "REVOKED"}}}'  # an empty list would be refused


def junk(announcement: DeviceAnnouncement, device_pub: str | None = None) -> DeviceAnnouncement:
    """The announcement with a chain that proves nothing (optionally for another device_pub)."""
    return announcement.model_copy(update={"identity_chain": JUNK_CHAIN,
                                           "device_pub": device_pub or announcement.device_pub})


async def raw_hello(env: Env, miner: int, announcements: list[DeviceAnnouncement]) -> Any:
    """A raw hub socket of ``env.miners[miner]`` that sent a Hello announcing ``announcements``."""
    sender = TestHost(ws_url=env.hub_url, miner=env.miners[miner], owner_hotkey=env.owner.hotkey_ss58, phones=[],
                      chain=env.chain, attest_period_blocks=ATTEST_PERIOD_BLOCKS, receipt_interval_s=0.5)
    ws = await sender.open_socket()
    await ws.send(Hello(miner_hotkey=sender.hotkey, host_version="raw", boot_ms=0,
                        devices=announcements).model_dump_json())
    return ws


async def squatter(env: Env, miner: int, announcements: list[DeviceAnnouncement]) -> Any:
    """A raw hub socket of ``env.miners[miner]`` whose Hello announces ``announcements``, once welcomed."""
    ws = await raw_hello(env, miner, announcements)
    assert isinstance(_GATEWAY_MESSAGE.validate_json(await asyncio.wait_for(ws.recv(), 5)), Welcome)
    return ws


def flood(template: DeviceAnnouncement, tag: int, count: int) -> list[DeviceAnnouncement]:
    """``count`` announcements of new device_pubs, each with a junk chain of its own (every one a cache miss)."""
    return [template.model_copy(update={"device_pub": f"{tag:02x}{i:062x}",
                                        "identity_chain": [b64e(b"junk %d %d" % (tag, i)), b64e(b"junk root")]})
            for i in range(count)]


def poisoned(bundle: AttestationBundle) -> AttestationBundle:
    """The bundle with an unparseable key algorithm in the serial chain's root (it used to crash verifiers)."""
    chain = [b64d(c) for c in bundle.serial_chain]
    chain[-1] = chain[-1].replace(EC_PUBLIC_KEY, bytes.fromhex("06072a8648ce3d0209"))
    return bundle.model_copy(update={"serial_chain": [b64e(c) for c in chain]})


async def test_a_squatter_cannot_take_an_offline_phone(env: Env) -> None:
    victim = await env.add_host(0, [phone(0), phone(1, "Pixel 9")])
    await env.admitted(2)
    pub = victim.device_pubs[0]
    real = await victim.announcement(victim.phones[0])
    await victim.drop()
    await until(lambda: not env.gw.registry.online())
    thief = await squatter(env, 1, [junk(real), real])  # a junk chain and the victim's own chain, copied
    await victim.connect()  # welcomed, never refused
    await env.admitted(2)
    device = env.gw.registry.get(pub)
    assert device is not None and device.owned and device.miner_hotkey == victim.hotkey
    nonce = new_nonce_hex()
    answer = await env.gw.hub.request_nonce(pub, nonce, env.validator.hotkey_ss58, 5)
    assert answer.signature is not None and device.identity_spki_der is not None
    assert verify_nonce_signature(device.identity_spki_der, nonce, env.validator.hotkey_ss58, pub,
                                  b64d(answer.signature))
    assert thief.close_code is None  # the squatter is not punished either: it just owns nothing
    await thief.close()


async def test_a_gateway_restart_race_cannot_lock_hosts_out(env: Env) -> None:
    a = await env.add_host(0, [phone(0), phone(1, "Pixel 9")])
    b = await env.add_host(1, [phone(2)], country="US")
    await env.admitted(3)
    public = [await a.announcement(p) for p in a.phones] + [await b.announcement(p) for p in b.phones]
    await env.stop_gateway()
    await a.drop()
    await b.drop()
    await env.start_gateway()
    thief = await squatter(env, 2, [junk(x) for x in public])  # the attacker dials in first
    assert env.gw.registry.online() == []
    await a.connect()
    await b.connect()
    await env.admitted(3)
    assert env.gw.registry.available_set() == sorted(a.device_pubs + b.device_pubs)
    await thief.close()


async def test_another_miners_device_gone_never_ends_a_lease(env: Env) -> None:
    """INC-SEC-1: a squatter announces a leased phone it cannot prove, then sends DeviceGone for it. The lease is not
    marked lost: past the reconnect grace it is still active and its actions still work."""
    victim = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    pub = victim.device_pubs[0]
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"device_pub": pub, "max_minutes": 2})).json()["lease_id"]
    assert (await client.post(f"/v1/leases/{lid}/actions", json={"action": "list_apps"})).status_code == 200
    thief = await squatter(env, 1, [junk(await victim.announcement(victim.phones[0]))])
    await thief.send(DeviceGone(device_pub=pub).model_dump_json())
    await asyncio.sleep(env.settings.timing.lease_reconnect_grace_s + 0.5)
    assert (await client.post(f"/v1/leases/{lid}/actions", json={"action": "list_apps"})).status_code == 200
    assert (await client.get(f"/v1/leases/{lid}")).json()["status"] == "active"
    await thief.close()
    assert (await client.delete(f"/v1/leases/{lid}")).json()["lease"]["end_reason"] == "released"


async def test_a_squat_in_a_device_gone_window_keeps_the_host_up(env: Env) -> None:
    victim = await env.add_host(0, [phone(0), phone(1, "Pixel 9")])
    await env.admitted(2)
    pub = victim.device_pubs[0]
    real = await victim.announcement(victim.phones[0])
    await victim.send(DeviceGone(device_pub=pub))  # e.g. the phone rebooted
    await until(lambda: len(env.gw.registry.online()) == 1)
    thief = await squatter(env, 1, [junk(real)])
    await victim.send(DeviceUpdate(device=real))
    await victim.push_bundles()
    await env.admitted(2)
    device = env.gw.registry.get(pub)
    assert victim.connected and device is not None and device.miner_hotkey == victim.hotkey
    await thief.close()


async def test_a_poisoned_bundle_is_rejected_and_never_relayed(env: Env) -> None:
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    registry = env.gw.registry
    (good,) = registry.relay_bundles()
    # The same period already verified: another bundle for it is ignored, the good one stays relayed.
    await host.send(BundlePush(bundle=poisoned(good)))
    await asyncio.sleep(0.2)
    assert registry.relay_bundles() == [good] and host.connected
    # A period without a verdict yet: the poisoned bundle is verified, rejected and not relayed.
    period = good.attest_period + 1
    head = await env.chain.current_block()
    await env.chain.mine(period * ATTEST_PERIOD_BLOCKS + 3 - head)
    await host.send(BundlePush(bundle=poisoned(await host.bundle(host.phones[0]))))
    device = registry.get(good.device_pub)
    assert device is not None
    verdict = await until(lambda: device.verdicts.get(period))
    assert not verdict.ok and verdict.reasons == (RejectReason.BAD_CHAIN,)
    assert host.connected and device.admitted and registry.relay_bundles() == [good]
    honest = await host.bundle(host.phones[0])
    await host.send(BundlePush(bundle=honest))
    await until(lambda: device.verdicts[period].ok)
    assert registry.relay_bundles() == [good, honest]


async def test_bundles_wait_for_the_status_list(make_env: EnvFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gateway_app, "STATUS_LIST_RETRY_MIN_S", 0.2)
    reachable = False

    def google(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=UNRELATED_REVOCATION) if reachable else httpx.Response(503)

    env = await make_env(app_kwargs={"status_lists": StatusListClient(transport=httpx.MockTransport(google))})
    host = await env.add_host(0, [phone(0), phone(1, "Pixel 9")])
    await asyncio.sleep(0.5)
    assert env.gw.registry.online() == []
    device = env.gw.registry.get(host.device_pubs[0])
    assert device is not None and "no_verified_bundle" in device.reasons
    ready = await env.client().get("/readyz")
    assert ready.status_code == 503 and ready.json()["checks"]["status_list"] is False
    reachable = True
    await env.admitted(2)  # no reconnect needed
    assert (await env.client().get("/readyz")).json()["checks"]["status_list"] is True


async def test_ota_fields_come_from_the_attestation(env: Env) -> None:
    host = await env.add_host(0, [phone(0)])  # attests Android 16, patch 202611, TEE
    await env.admitted(1)
    real = await host.announcement(host.phones[0])
    pub = real.device_pub
    # The host still announces the facts from before an OTA update, and K_id fell back from StrongBox to the TEE.
    stale = real.model_copy(update={"spec": real.spec.model_copy(update={
        "android_release": "15", "sdk_int": 35, "os_patch_level": 202601, "security_level": SecurityLevel.STRONGBOX})})
    await host.send(DeviceUpdate(device=stale))
    registry = env.gw.registry
    await until(lambda: registry.get(pub).announcement.spec.android_release == "15")  # type: ignore[union-attr]
    assert registry.get(pub).admitted  # type: ignore[union-attr]
    _key, client = await env.renter()
    (offer,) = (await client.get("/v1/devices", params={"android_min": 16})).json()
    assert offer["android_release"] == "16"


async def test_junk_announcements_are_capped_and_not_kept(env: Env) -> None:
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    registry = env.gw.registry
    template = await host.announcement(host.phones[0])
    thief = await squatter(env, 1, [])
    for i in range(MAX_DEVICES_PER_HOST):
        await thief.send(DeviceUpdate(device=junk(template, f"{i:064x}")).model_dump_json())
    await until(lambda: len(registry.devices()) == 1 + MAX_DEVICES_PER_HOST, within=20)
    assert all(not d.owned and not d.admitted for d in registry.devices() if d.device_pub != template.device_pub)
    await thief.send(DeviceUpdate(device=junk(template, "f" * 64)).model_dump_json())  # one too many
    assert await close_code(thief) == 1008
    await until(lambda: [d.device_pub for d in registry.devices()] == [template.device_pub])
    oversized = junk(template, "e" * 64).model_copy(update={"identity_chain": [b64e(b"x" * 16_000)] * 4})
    thief = await squatter(env, 1, [])
    await thief.send(DeviceUpdate(device=oversized).model_dump_json())
    assert await close_code(thief) == 1008
    assert host.connected and registry.get(template.device_pub).admitted  # type: ignore[union-attr]


async def test_bundle_spam_costs_no_chain_reads(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    reads: list[int] = []
    block_hash = env.chain.block_hash

    async def counting(block: int) -> str:
        reads.append(block)
        return await block_hash(block)

    monkeypatch.setattr(env.chain, "block_hash", counting)
    (good,) = env.gw.registry.relay_bundles()
    for i in range(100):
        await host.send(BundlePush(bundle=good.model_copy(update={"anchor_block": 1, "created_ms": i})))
    far = good.attest_period + 50
    await host.send(BundlePush(bundle=good.model_copy(update={"attest_period": far,
                                                              "anchor_block": far * ATTEST_PERIOD_BLOCKS})))
    thief = await squatter(env, 1, [junk(await host.announcement(host.phones[0]), "d" * 64)])
    await thief.send(BundlePush(bundle=good.model_copy(update={
        "miner_hotkey": env.miners[1].hotkey_ss58, "device_pub": "d" * 64})).model_dump_json())
    await asyncio.sleep(0.5)
    assert reads == [] and host.connected and thief.close_code is None
    await thief.close()


async def test_offline_phones_are_forgotten_after_the_reconnect_grace(env: Env) -> None:
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    pub = host.device_pubs[0]
    thief = await squatter(env, 1, [junk(await host.announcement(host.phones[0]), "c" * 64)])
    assert env.gw.registry.get("c" * 64) is not None
    await thief.close()
    await until(lambda: env.gw.registry.get("c" * 64) is None)  # never proven: dropped with its socket
    await host.drop()
    await asyncio.sleep(0.3)
    assert env.gw.registry.get(pub) is not None  # kept for a reconnect within the grace
    await until(lambda: env.gw.registry.get(pub) is None, within=5)
    await host.connect()
    await env.admitted(1)


async def test_frames_of_ended_leases_cost_no_lookups(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"max_minutes": 1})).json()["lease_id"]
    await client.delete(f"/v1/leases/{lid}")
    lookups: list[str] = []
    lease_owner = env.gw.leases.lease_owner

    async def counting(lease_id: str) -> str | None:
        lookups.append(lease_id)
        return await lease_owner(lease_id)

    monkeypatch.setattr(env.gw.leases, "lease_owner", counting)
    for i in range(50):
        await host.send_raw(encode_frame(lid, i, b"\xff\xd8 not a real jpeg"))
    await asyncio.sleep(0.3)
    assert lookups == [] and host.connected


async def test_an_oversized_bundle_closes_the_socket(env: Env) -> None:
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    (good,) = env.gw.registry.relay_bundles()
    ws = await host.open_socket()  # a second socket of the same miner replaces the first
    await ws.send((await host.hello()).model_dump_json())
    assert isinstance(_GATEWAY_MESSAGE.validate_json(await asyncio.wait_for(ws.recv(), 5)), Welcome)
    huge = good.model_copy(update={"identity_chain": [b64e(b"\x30" * 16_000)] * 8})  # schema-valid, over 128 KiB
    await ws.send(BundlePush(bundle=huge).model_dump_json())
    assert await close_code(ws) == 1008


# ---------------------------------------------------------------------------------------------- round 3


@pytest.mark.parametrize("chain", ["junk", "copied"])
async def test_another_miners_device_gone_never_touches_a_lease(env: Env, chain: str) -> None:
    """INC-SEC-1, INC-DT-2: a squatter announced another miner's leased phone and sent DeviceGone: the lease was marked
    lost, refused every renter action and ended device_lost, while its own host stayed connected."""
    victim = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    pub = victim.device_pubs[0]
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"max_minutes": 2})).json()["lease_id"]
    assert env.gw.leases.is_active(lid)
    real = await victim.announcement(victim.phones[0])
    faults = HOST_FAULTS.value(reason="foreign_device_gone")
    thief = await squatter(env, 1, [real if chain == "copied" else junk(real)])
    await thief.send(DeviceGone(device_pub=pub).model_dump_json())
    await until(lambda: HOST_FAULTS.value(reason="foreign_device_gone") == faults + 1)
    await asyncio.sleep(2 * env.settings.timing.lease_reconnect_grace_s)
    assert env.gw.leases.is_active(lid) and env.gw.leases._live[lid].lost_since_ms is None  # noqa: SLF001
    assert (await client.post(f"/v1/leases/{lid}/actions", json={"action": "list_apps"})).status_code == 200
    conn = env.gw.hub.connection(victim.hotkey)
    device = env.gw.registry.get(pub)
    assert conn is not None and device is not None and device.conn_id == conn.conn_id
    await thief.send(DeviceGone(device_pub=pub).model_dump_json())  # no longer announced on its socket
    assert await close_code(thief) == 1008


async def test_the_owners_device_gone_still_ends_its_lease(env: Env) -> None:
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"max_minutes": 2})).json()["lease_id"]
    await host.send(DeviceGone(device_pub=host.device_pubs[0]))
    closed = await until(lambda: closed_lease(client, lid), within=5)
    assert closed.lease.end_reason.value == "device_lost"


async def test_a_socket_replaced_during_its_hello_binds_and_reconciles_nothing(env: Env,
                                                                              monkeypatch: pytest.MonkeyPatch) -> None:
    """DT2-1: the host reconnected while the gateway still verified its previous Hello. The old socket's loop went on:
    it bound phones to the dead socket and its stale Hello ended the lease the host had started on the new one."""
    host = await env.add_host(0, [phone(0), phone(1, "Pixel 9")])
    await env.admitted(2)
    a, b = host.device_pubs
    registry = env.gw.registry
    stale = await host.hello()  # announces both phones and no open lease
    b_leaf = b64d(stale.devices[1].identity_chain[0])
    await host.drop()
    await until(lambda: not registry.online())
    identities = registry._identities  # noqa: SLF001
    verdict = identities.verdict
    entered, release = asyncio.Event(), asyncio.Event()

    async def held_for_b(chain_der: list[bytes], **kwargs: Any) -> IdentityVerdict:
        if chain_der[0] == b_leaf:
            entered.set()
            await release.wait()
        return await verdict(chain_der, **kwargs)

    monkeypatch.setattr(identities, "verdict", held_for_b)
    old = await host.open_socket()
    await old.send(stale.model_dump_json())
    await asyncio.wait_for(entered.wait(), 5)  # phone A is bound to the old socket, B's chain is being verified
    host.phones, (gone_phone,) = host.phones[:1], host.phones[1:]  # the host comes back with phone A only
    await gone_phone.close()
    await host.connect()
    await env.admitted(1)
    _key, client = await env.renter()
    lid = (await client.post("/v1/leases", json={"device_pub": a, "max_minutes": 2})).json()["lease_id"]
    assert env.gw.leases.is_active(lid)
    release.set()
    await asyncio.sleep(0.5)
    assert env.gw.leases.is_active(lid)  # the old socket's Hello reconciled nothing
    conn = env.gw.hub.connection(host.hotkey)
    device_a, device_b = registry.get(a), registry.get(b)
    assert conn is not None and device_a is not None and device_a.conn_id == conn.conn_id
    assert device_b is None or device_b.conn_id is None  # nothing is bound to the dead socket
    answer = await env.gw.hub.request_nonce(a, new_nonce_hex(), env.validator.hotkey_ss58, 5)
    assert answer.signature is not None
    await client.delete(f"/v1/leases/{lid}")
    await host.drop()
    await until(lambda: registry.available_set() == [])
    with contextlib.suppress(Exception):
        await old.close()


async def test_replaced_sockets_leave_no_records_behind(env: Env) -> None:
    """devicetrust NEW-1: a replaced socket's Hello loop went on binding unproven records to the dead socket, and
    nothing removed them: one hotkey grew the gateway's memory without bound by reconnecting."""
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    template = await host.announcement(host.phones[0])
    sockets = []
    for tag in range(10):
        sockets.append(await raw_hello(env, 1, flood(template, tag, 500)))
        await asyncio.sleep(0.02)
    for ws in sockets:
        with contextlib.suppress(Exception):
            await ws.close()
    registry = env.gw.registry
    await until(lambda: [d for d in registry.devices() if not d.owned] == [], within=20)
    assert [d.device_pub for d in registry.devices()] == [template.device_pub]


async def test_reconnecting_with_new_chains_verifies_one_at_a_time(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    """INC-DT-8: every replaced socket kept verifying its whole Hello, all of them at once on the shared executor, so
    one hotkey reconnecting with fresh chains queued work without bound ahead of every honest host."""
    host = await env.add_host(0, [phone(0)])
    await env.admitted(1)
    template = await host.announcement(host.phones[0])
    lock = threading.Lock()
    calls: list[str] = []
    running, most = [0], [0]
    real = cache_module.verify_identity_chain

    def slow(chain_der: list[bytes], *, miner_hotkey: str, config: Any) -> IdentityVerdict:
        with lock:
            calls.append(miner_hotkey)
            running[0] += 1
            most[0] = max(most[0], running[0])
        time.sleep(0.02)  # a costly chain
        with lock:
            running[0] -= 1
        return real(chain_der, miner_hotkey=miner_hotkey, config=config)

    monkeypatch.setattr(cache_module, "verify_identity_chain", slow)
    sockets = []
    for tag in range(8):
        sockets.append(await raw_hello(env, 1, flood(template, tag, 40)))
        await asyncio.sleep(0.01)
    last = sockets[-1]
    assert isinstance(_GATEWAY_MESSAGE.validate_json(await asyncio.wait_for(last.recv(), 10)), Welcome)
    await asyncio.sleep(0.3)
    assert len(calls) <= 40 + len(sockets) and most[0] == 1
    for ws in sockets:
        with contextlib.suppress(Exception):
            await ws.close()


async def test_copied_chains_prove_nothing_with_the_challenge_rule_relaxed(make_env: EnvFactory) -> None:
    """SEC2-2: where the challenge rule was relaxed, a copied chain proved the victim's device_pub for the thief's
    hotkey: dialing in first after a gateway restart, the thief locked the owner out of its own phones."""
    env = await make_env(settings_kwargs={"attestation_policy": {"challenge": "off"}})
    host = await env.add_host(0, [phone(0), phone(1, "Pixel 9")])
    await env.admitted(2)
    copied = [await host.announcement(p) for p in host.phones]
    await env.stop_gateway()
    await host.drop()
    await env.start_gateway()
    thief = await squatter(env, 2, copied)
    assert not any(d.owned for d in env.gw.registry.devices())
    await host.connect()
    await env.admitted(2)
    owners = {d.miner_hotkey for d in env.gw.registry.devices() if d.owned}
    assert owners == {host.hotkey}
    await thief.close()


async def test_a_revoked_certificate_withdraws_an_admitted_phone(make_env: EnvFactory) -> None:
    """DT2-2: a new status list never touched ok verdicts, so the gateway rented out a phone whose attestation key
    Google had revoked (validators already excluded it), for up to two attestation periods."""
    listing: dict[str, dict[str, Any]] = {"entries": {"5ca1ab1e": {"status": "REVOKED"}}}

    def google(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=json.dumps(listing).encode())

    env = await make_env(app_kwargs={"status_lists": StatusListClient(transport=httpx.MockTransport(google))})
    host = await env.add_host(0, [phone(0), phone(1, "Pixel 9")])
    await env.admitted(2)
    registry = env.gw.registry
    revoked, kept = host.device_pubs
    device = registry.get(revoked)
    assert device is not None
    verdict = device.best_verdict(registry.attest_period)
    assert verdict is not None
    listing["entries"][verdict.cert_serials[1]] = {"status": "REVOKED"}  # its K_id attestation certificate
    assert env.gw.status_lists is not None and await env.gw.status_lists.refresh() is not None
    await registry.reverify(stale_status_list=True)  # what the status-list loop does with every new list
    assert not device.admitted and device.best_verdict(registry.attest_period) is None
    _key, client = await env.renter()
    assert [o["device_pub"] for o in (await client.get("/v1/devices")).json()] == [kept]
