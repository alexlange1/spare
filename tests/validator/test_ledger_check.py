"""Ledger checks: period verdicts (good, late, missing, forked, bad signature), trust, available sets, allocation."""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
from typing import Any

import httpx
import pytest

from spare.chain.keys import dev_bundle, keypair_from_dev_uri
from spare.config import SimPhoneSpec
from spare.crypto import p256, sr25519
from spare.crypto.merkle import sorted_ascii_root
from spare.ledger.leaves import Candidate, LeaseFacts, build_lease_leaf
from spare.ledger.period import PeriodBuilder
from spare.protocol.attest import device_pub_from_spki
from spare.protocol.common import new_lease_id, new_nonce_hex
from spare.protocol.ledger import AllocMode, AvailableEntry, Rail
from spare.protocol.status import PeriodVerdict
from spare.protocol.trust import TrustInfo, trust_message
from spare.validator.gateway_client import GatewayProtocolError, TrustDocument
from spare.validator.ledger_check import allocation_choice, sample_leaves, verified_available
from spare.validator.service import ValidatorService
from spare.validator.store import META_FIRST_LEDGER_PERIOD, META_LEDGER_FROM, META_SAMPLE_KEY, ValidatorStore
from tests.scoring.builders import hotkey, lease_leaf

from .helpers import MOCK, World, announcement, device_pub_of, make_bundle

V = PeriodVerdict


async def _check(world: World, service: ValidatorService) -> dict[int, PeriodVerdict]:
    await service.watcher.scan_to_head()
    return await service.ledger.check_once()


def _own(world: World, verdicts: dict[int, PeriodVerdict]) -> dict[int, PeriodVerdict]:
    return {p: v for p, v in verdicts.items() if p >= world.gateway.first_period}


async def test_good_periods(world: World, service: ValidatorService) -> None:
    await world.advance(7)
    verdicts = _own(world, await _check(world, service))
    assert len(verdicts) >= 3 and set(verdicts.values()) == {V.GOOD}
    assert service.ledger.gateway_key == world.gateway_signer.ss58_address
    assert service.ledger.buyback_coldkey == world.buyback.coldkey_ss58
    assert service.ledger.gateway_reachable
    stored = await service.store.period_verdicts()
    assert all(stored[p] == "good" for p in verdicts)
    first = world.gateway.first_period
    assert await service.store.available_checked(first) is True
    # nothing changes on a second round (idempotent)
    assert _own(world, await _check(world, service)) == verdicts


async def test_periods_before_the_gateways_first_are_neither_good_nor_bad(world: World,
                                                                           service: ValidatorService) -> None:
    """Lead decision P: the periods before the gateway's first ledger period were judged unchained (there is no file
    for them) and the status API showed them, so the website painted them red; scoring and the status leave them
    out (they add nothing, like a period with up_ms 0)."""
    await world.advance(8)
    verdicts = await _check(world, service)
    first = world.gateway.first_period
    assert {verdicts[p] for p in verdicts if p < first} == {V.UNCHAINED}  # still judged by the ledger checks
    assert await service.store.meta_int(META_FIRST_LEDGER_PERIOD) == first
    current = await service.runner.score_round()
    assert current is not None and current.window.first_period < first <= current.window.last_period
    assert [p.period for p in current.inputs.periods] == list(range(first, current.window.last_period + 1))
    status = await service.runner.status()
    assert sorted(status.periods) == list(range(first, current.window.last_period + 1))
    assert set(status.periods.values()) == {V.GOOD}


async def test_a_restart_is_never_taken_for_the_first_ledger_period(world: World, service: ValidatorService) -> None:
    """ECO2-1: a header with prev = zeros is the gateway's first period only when no file of the period before it is
    stored; a restart in the middle of the ledger never becomes it, also for a validator that starts after the real
    first period (a later zero-prev header would otherwise restart the gamma count unnoticed)."""
    gw = world.gateway
    restart = gw.first_period + 3
    gw.restart_at.add(restart)
    await service.store.set_meta(META_LEDGER_FROM, str(gw.first_period + 1))  # started after the real first period
    await world.advance(12)
    verdicts = await _check(world, service)
    stored = await service.store.period_file(restart)
    assert stored is not None and stored[2] == V.GOOD.value and verdicts[restart] is V.UNCHAINED  # a signed file
    assert await service.store.meta_int(META_FIRST_LEDGER_PERIOD) is None
    assert (await service.store.gamma_high_water() or (0, 0))[0] < restart


async def test_missing_and_late_commitments(world: World, service: ValidatorService) -> None:
    gw = world.gateway
    q = gw.first_period + 1
    gw.skip_commit.update({q, q + 1, q + 2})
    await world.advance(2 * (q + 4 - gw.first_period) + 1)  # closes q..q+3; only q+3 is committed on time
    verdicts = await _check(world, service)
    assert verdicts[gw.first_period] is V.GOOD
    assert verdicts[q] is V.LATE_COMMIT and verdicts[q + 1] is V.LATE_COMMIT
    assert verdicts[q + 2] is V.GOOD  # covered through q+3's prev link before its deadline
    last = gw.next_period
    gw.skip_commit.update(range(last, last + 10))  # the gateway stops committing altogether
    await world.advance(5)
    verdicts = await _check(world, service)
    assert verdicts[last] is V.MISSING_COMMIT


async def test_forked_commitment_is_fraud(world: World, service: ValidatorService) -> None:
    await world.advance(5)
    gw = world.gateway
    period = gw.first_period
    await gw.commit(period, "ab" * 32)
    await world.chain.mine(3)
    verdicts = await _check(world, service)
    assert verdicts[period] is V.FORKED
    kinds = {kind for kind, *_ in await service.store.fraud_evidence()}
    assert "fork_commit" in kinds


async def test_second_signed_header_is_fork_evidence(world: World, service: ValidatorService) -> None:
    await world.advance(5)
    await _check(world, service)
    gw = world.gateway
    head = max(gw.files)
    alternative = gw.builder.build(head, [], gw.files[head].header.prev, available=[AvailableEntry("cd" * 32, 1)],
                                   up_ms=gw.period_ms)
    gw.files[head] = alternative
    verdicts = await _check(world, service)
    assert verdicts[head] is V.FORKED
    assert ("fork_header", str(head)) in {(k, r) for k, r, *_ in await service.store.fraud_evidence()}


async def test_file_signed_by_another_key(world: World, service: ValidatorService) -> None:
    gw = world.gateway
    rogue = PeriodBuilder(netuid=gw.netuid, period_ms=gw.period_ms, signer=keypair_from_dev_uri("//Rogue", MOCK))
    honest = gw.builder
    gw.builder = rogue
    await world.advance(3)
    gw.builder = honest
    await world.advance(2)
    verdicts = await _check(world, service)
    assert verdicts[gw.first_period] is V.BAD_SIG


async def test_untrusted_trust_message_stops_file_checks(world: World, service: ValidatorService) -> None:
    world.gateway.trust_signer = dev_bundle("//Rogue/Cold", "//Rogue", MOCK)
    await world.advance(5)
    verdicts = _own(world, await _check(world, service))
    assert service.ledger.gateway_key is None
    assert set(verdicts.values()) == {V.FILE_UNAVAILABLE}


async def test_wrong_available_set_is_a_bad_header(world: World, service: ValidatorService) -> None:
    await world.advance(5)
    gw = world.gateway
    gw.available[gw.first_period] = ["ee" * 32]
    verdicts = await _check(world, service)
    assert verdicts[gw.first_period] is V.BAD_HEADER
    assert await service.store.available_checked(gw.first_period) is False


def _filter_leaf(world: World, *, chosen_idle: int, other_idle: int) -> tuple[object, list[str]]:
    key, other = p256.derive_private_key(b"alloc-a"), p256.derive_private_key(b"alloc-b")
    dev_a = device_pub_from_spki(p256.spki_der_of(key.public_key()))
    dev_b = device_pub_from_spki(p256.spki_der_of(other.public_key()))
    now = world.clock()
    lease_id = new_lease_id()
    candidates = (Candidate(dev_a, chosen_idle), Candidate(dev_b, other_idle))
    facts = LeaseFacts(lease_id=lease_id, miner_hotkey=world.owner.hotkey_ss58, device_pub=dev_a,
                       gateway_nonce=new_nonce_hex(), renter_ref="r", rail=Rail.FAKE, rail_ref="x",
                       price_uusd_per_min=30_000, metered_ms=0, start_ms=now - 10, end_ms=now, demand_class="pixel-8a",
                       alloc=AllocMode.FILTER, candidates=candidates, filter_model="pixel-8a")
    leaf = build_lease_leaf(facts, [], identity_spki_der=p256.spki_der_of(key.public_key()), pepper=b"p" * 16,
                            period_ms=world.period_ms, receipt_interval_ms=500, tolerance_ms=500).leaf
    return leaf, sorted(c.entry for c in candidates)


async def test_allocation_audit(world: World, service: ValidatorService) -> None:
    gw = world.gateway
    honest, honest_entries = _filter_leaf(world, chosen_idle=10, other_idle=50)
    rigged, rigged_entries = _filter_leaf(world, chosen_idle=90, other_idle=50)
    period = honest.period  # type: ignore[attr-defined]
    gw.extra_leaves[period] = [honest, rigged]  # type: ignore[list-item]
    gw.extra_candidates[honest.lease_id] = honest_entries  # type: ignore[attr-defined]
    gw.extra_candidates[rigged.lease_id] = rigged_entries  # type: ignore[attr-defined]
    await world.advance(5)
    await _check(world, service)
    audits = {(lease, kind): ok for lease, _, kind, ok, _ in await service.store.leaf_audits(period)}
    assert audits[(honest.lease_id, "alloc")] is True  # type: ignore[attr-defined]
    assert audits[(rigged.lease_id, "alloc")] is False  # type: ignore[attr-defined]
    fraud = {(k, r) for k, r, *_ in await service.store.fraud_evidence()}
    assert ("alloc", f"{period}:{rigged.lease_id}") in fraud  # type: ignore[attr-defined]


def test_allocation_rule_ties_break_by_hash() -> None:
    lease_id = "ls_" + "0" * 24
    a, b = "aa" * 32, "bb" * 32
    import hashlib

    expected = min((a, b), key=lambda d: hashlib.sha256((lease_id + d).encode()).digest())
    assert allocation_choice(lease_id, [f"{a}|5", f"{b}|5"]) == expected
    assert allocation_choice(lease_id, [f"{a}|7", f"{b}|5"]) == b


def test_trust_document_reads_only_the_signed_message() -> None:
    owner = dev_bundle("//Spare/Owner/Cold", "//Spare/Owner", MOCK)
    gateway_key = keypair_from_dev_uri("//Spare/Gateway", MOCK).ss58_address
    buyback = dev_bundle("//Spare/Buyback", None, MOCK).coldkey_ss58
    message = trust_message(gateway_key, buyback, 4)
    info = TrustInfo(gateway_key=gateway_key, buyback_coldkey=buyback, owner_hotkey=owner.hotkey_ss58, revision=4,
                     message=message, signature=sr25519.sign(owner.coldkey, message.encode()))
    doc = TrustDocument.parse(info.model_dump(mode="json"))
    assert (doc.gateway_key, doc.buyback_coldkey, doc.revision) == (gateway_key, buyback, 4)
    assert doc.verify(owner.coldkey_ss58) and not doc.verify(owner.hotkey_ss58)
    unsigned_fields = {**info.model_dump(mode="json"), "gateway_key": owner.hotkey_ss58}  # never trusted
    assert TrustDocument.parse(unsigned_fields).gateway_key == gateway_key
    without_buyback = trust_message(gateway_key, "", 4)
    for bad in ({"message": without_buyback, "signature": info.signature},
                {"message": message + "0", "signature": "zz" * 64}, {"message": "spare-trust:x"}, ["not a dict"]):
        with pytest.raises(GatewayProtocolError):
            TrustDocument.parse(bad)


def test_verified_available_checks_the_entries_against_the_header() -> None:
    """The available set must be the rooted one and keep the set's rules: one well-formed entry per phone, admitted
    no longer than the gateway ran (a header can sign a root over anything)."""
    signer = keypair_from_dev_uri("//Spare/Gateway", MOCK)
    entries = [AvailableEntry("aa" * 32, 1_500, leases=2, failures=1), AvailableEntry("bb" * 32, 2_000)]
    header = PeriodBuilder(netuid=2, period_ms=2_000, signer=signer).build(
        900, [], "00" * 32, available=entries, up_ms=2_000).header
    served = [e.entry for e in entries]
    assert verified_available(served, header) == tuple(entries)
    assert verified_available(list(reversed(served)), header) == tuple(entries)
    assert verified_available(served[:1], header) is None  # not the rooted set
    assert verified_available([*served[:1], served[1].upper()], header) is None  # malformed
    overlong = [AvailableEntry("aa" * 32, 2_001).entry]
    forged = header.model_copy(update={"available_root": sorted_ascii_root(overlong), "available_count": 1})
    assert verified_available(overlong, forged) is None
    twice = [AvailableEntry("aa" * 32, 5).entry, AvailableEntry("aa" * 32, 6).entry]
    forged = header.model_copy(update={"available_root": sorted_ascii_root(twice), "available_count": 2})
    assert verified_available(twice, forged) is None


async def test_scoring_periods_carry_up_time_only_with_a_verified_available_set(
        world: World, service: ValidatorService) -> None:
    await world.add_miner(1, [SimPhoneSpec(index=0, seed=11)])
    (phone_pub,) = world.gateway.phones
    await world.advance(7)
    await _check(world, service)
    first = world.gateway.first_period
    periods, _headers = await service.runner._periods(first, first + 2)  # noqa: SLF001
    assert all(p.verdict is V.GOOD and p.up_ms == world.period_ms for p in periods)
    assert all(p.available == (AvailableEntry(phone_pub, world.period_ms),) for p in periods)
    async with service.store._lock:  # noqa: SLF001 - as if the available set of the second period never arrived
        await service.store._conn().execute("DELETE FROM period_available_checked WHERE period = ?", (first + 1,))
        await service.store._conn().commit()
    periods, _headers = await service.runner._periods(first, first + 2)  # noqa: SLF001
    assert [(p.up_ms, len(p.available)) for p in periods] == [(world.period_ms, 1), (0, 0), (world.period_ms, 1)]


async def test_the_audit_sample_is_keyed_by_a_secret_only_this_validator_knows(tmp_path: Path) -> None:
    """ECO-7: the gateway cannot rank leaves the way a validator does, so it cannot grind lease ids out of every
    sample; each validator's key is random, kept across restarts."""
    stores = [ValidatorStore(tmp_path / f"v{i}.sqlite3") for i in range(2)]
    for store in stores:
        await store.open()
    keys = [await store.secret(META_SAMPLE_KEY) for store in stores]
    await stores[0].close()
    await stores[0].open()
    try:
        assert len(keys[0]) == 32 and keys[0] != keys[1]
        assert await stores[0].secret(META_SAMPLE_KEY) == keys[0]
    finally:
        for store in stores:
            await store.close()
    leaves = [lease_leaf(i, period=7, uid=1, pub=i, amount=1_000) for i in range(1, 41)]
    samples = [sample_leaves(leaves, key=key, period=7, size=8, everything=False) for key in keys]
    assert len(samples[0]) == 8 and samples[0] != samples[1]
    public = sorted(range(40), key=lambda i: hashlib.sha256(f"{hotkey(9)}|7|{leaves[i].lease_id}".encode()).digest())
    assert samples[0] != sorted(public[:8])  # the old public rank (validator hotkey, period) predicts nothing


async def _verified_lease(world: World, service: ValidatorService) -> dict[str, Any]:
    """A lease of a phone this validator verified, released after a few receipts: its published leaf."""
    miner = await world.add_miner(1, [SimPhoneSpec(index=0, seed=31)])
    phone = miner.phones[0]
    period = await world.current_attest_period()
    await world.enter_attest_period(period)
    await service.bundles.submit(await make_bundle(world, miner, phone, period), await announcement(miner, phone),
                                 "probe")
    await service.bundles.verify_pending()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=world.gateway.app),
                                 base_url="http://gateway.test") as client:
        headers = {"Authorization": f"Bearer {(await client.post('/v1/accounts')).json()['api_key']}"}
        lease = (await client.post("/v1/leases", headers=headers, json={
            "device_pub": await device_pub_of(miner, phone), "max_minutes": 1})).json()
        await asyncio.sleep(1.2)
        leaf: dict[str, Any] = (await client.delete(f"/v1/leases/{lease['lease_id']}", headers=headers)).json()["leaf"]
    return leaf


async def test_a_withheld_audit_costs_its_period_until_it_is_answered(world: World,
                                                                      service: ValidatorService) -> None:
    """ECO-7: a receipts audit the gateway answers with 503 (while it serves its ledger head) is not dropped: once
    the period settles it pays nothing until the gateway answers, and withholding it a whole window is fraud."""
    leaf = await _verified_lease(world, service)
    period = leaf["period"]
    world.gateway.withhold_receipts.add(leaf["lease_id"])
    while period not in world.gateway.files:
        await world.advance(0.5)
    assert (await _check(world, service))[period] is V.GOOD  # asked and not answered, but not settled yet
    (withheld,) = await service.store.withheld_audits()
    assert (withheld.period, withheld.lease_id, withheld.kind) == (period, leaf["lease_id"], "receipts")
    timing = world.settings.timing
    await world.advance(((period + 1 + timing.settlement_periods) * world.period_ms - world.clock()) / 1000 + 0.1)
    assert (await _check(world, service))[period] is V.FILE_UNAVAILABLE  # settled while withheld: no usage
    await world.advance((withheld.first_ms + timing.window_periods * world.period_ms - world.clock()) / 1000 + 0.1)
    await _check(world, service)
    assert ("withheld", f"{period}:{leaf['lease_id']}:0:receipts") in {
        (kind, ref) for kind, ref, *_ in await service.store.fraud_evidence()}
    world.gateway.withhold_receipts.clear()
    assert (await _check(world, service))[period] is V.GOOD  # answered: the period counts again
    assert await service.store.withheld_audits() == []
    assert [(lease, kind, ok) for lease, _, kind, ok, _ in await service.store.leaf_audits(period)] == [
        (leaf["lease_id"], "receipts", True)]
