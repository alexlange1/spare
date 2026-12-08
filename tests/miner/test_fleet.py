"""Fleet: enrollment, refusal, health events, stray sessions and nonce answers."""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path

import pytest

from spare.attestation.bundle import verify_nonce_signature
from spare.miner.fleet import (
    EnrollmentRefused,
    Fleet,
    PhoneEvent,
    PhoneEventKind,
    PhoneState,
    check_capabilities,
    device_pub_of_chain,
)
from spare.miner.store import MinerStore
from spare.phones.adb import AdbPhone, AdbPhoneTimeouts
from spare.phones.adbtool import Adb
from spare.phones.transport import PhoneCapabilities, PhoneError
from spare.protocol.common import b64d, new_lease_id, new_nonce_hex
from spare.protocol.hub import NONCES_PER_PROBE_INTERVAL, SignNonce
from tests.fixtures.phones.fakes import DEVICE_PUB, SERIAL, SQUATTER_PUB, FakeAdb, FakeAgent

from .helpers import HOST_INFO, MINER, VALIDATOR_A, VALIDATOR_B, FlakyPhone, sim_phones


def make_fleet(transports: list) -> tuple[Fleet, list[PhoneEvent]]:  # noqa: ANN001
    fleet = Fleet(transports, miner_hotkey=MINER.hotkey_ss58, host=HOST_INFO, health_interval_s=0.05,
                  health_timeout_s=2.0)
    events: list[PhoneEvent] = []

    async def record(event: PhoneEvent) -> None:
        events.append(event)

    fleet.add_listener(record)
    return fleet, events


def kinds(events: list[PhoneEvent]) -> list[PhoneEventKind]:
    return [e.kind for e in events]


async def test_enrollment_matches_the_phone_identity(tmp_path: Path) -> None:
    phones = sim_phones(tmp_path, 2)
    fleet, events = make_fleet(phones)
    await fleet.start()
    try:
        assert len(fleet.ready()) == 2
        for managed, phone in zip(fleet.phones, phones, strict=True):
            assert managed.device_pub == phone.agent.device_pub
            assert managed.spec is not None and managed.spec.model_slug == "pixel-8a"
            assert device_pub_of_chain(managed.identity_chain) == managed.device_pub
        anns = fleet.announcements()
        assert [a.status.value for a in anns] == ["available", "available"]
        assert kinds(events) == [PhoneEventKind.ENROLLED, PhoneEventKind.ENROLLED]
        assert all(p.label.startswith("phone-") for p in fleet.phones)
    finally:
        await fleet.close()


@pytest.mark.parametrize(("extra", "reason"), [
    ({"headless_system_user": "true"}, "headless"),
    ({"multi_user": "false"}, "multiple users"),
])
async def test_unsuitable_phones_are_refused(extra: dict[str, str], reason: str) -> None:
    (inner,) = sim_phones(None, 1)
    fleet, events = make_fleet([FlakyPhone(inner, caps_extra=extra)])
    await fleet.start()
    try:
        (phone,) = fleet.phones
        assert phone.state is PhoneState.REFUSED and reason in (phone.refused_reason or "")
        assert phone.device_pub is None and inner.agent.device_pub is None  # never enrolled
        assert fleet.announcements() == [] and events == []
        await fleet.check_all()
        assert phone.state is PhoneState.REFUSED
    finally:
        await fleet.close()


def test_check_capabilities() -> None:
    check_capabilities(PhoneCapabilities(device_owner=True, id_attestation=True, strongbox=False))
    with pytest.raises(EnrollmentRefused):
        check_capabilities(PhoneCapabilities(device_owner=False, id_attestation=True, strongbox=False))


def test_device_pub_of_bad_chain() -> None:
    with pytest.raises(PhoneError):
        device_pub_of_chain([])
    with pytest.raises(PhoneError):
        device_pub_of_chain([b"not a certificate"])


async def test_offline_phone_enrolls_later_and_lost_phone_comes_back() -> None:
    (inner,) = sim_phones(None, 1)
    flaky = FlakyPhone(inner, down=True)
    fleet, events = make_fleet([flaky])
    await fleet.start()
    try:
        (phone,) = fleet.phones
        assert phone.state is PhoneState.PENDING and not phone.enrolled
        flaky.down = False
        await fleet.check_all()
        assert phone.state is PhoneState.READY and kinds(events) == [PhoneEventKind.ENROLLED]
        flaky.down = True
        await fleet.check_all()
        assert phone.state is PhoneState.READY  # one failure is not yet a loss
        await fleet.check_all()
        assert phone.state is PhoneState.LOST and kinds(events)[-1] is PhoneEventKind.LOST
        assert fleet.announcements()[0].status.value == "offline"
        flaky.down = False
        await fleet.check_all()
        assert phone.state is PhoneState.READY and kinds(events)[-1] is PhoneEventKind.BACK
    finally:
        await fleet.close()


async def test_reboot_is_detected() -> None:
    (inner,) = sim_phones(None, 1)
    fleet, events = make_fleet([inner])
    await fleet.start()
    try:
        boot = fleet.phones[0].boot_id
        inner.agent.reboot()
        await fleet.check_all()
        assert PhoneEventKind.REBOOTED in kinds(events)
        assert fleet.phones[0].boot_id != boot and fleet.phones[0].state is PhoneState.READY
    finally:
        await fleet.close()


async def test_an_ota_update_reaches_the_announcement() -> None:
    (inner,) = sim_phones(None, 1)
    fleet, events = make_fleet([inner])
    await fleet.start()
    try:
        assert fleet.announcements()[0].spec.os_patch_level == 202611
        agent = inner.agent
        agent._spec = agent.spec.model_copy(update={"patch_level": 202612})  # noqa: SLF001 - the OTA installs
        agent.reboot()
        await fleet.check_all()
        assert kinds(events)[-1] is PhoneEventKind.REBOOTED  # the host re-announces on this event
        assert fleet.phones[0].spec is not None and fleet.phones[0].spec.os_patch_level == 202612
        assert fleet.announcements()[0].spec.os_patch_level == 202612
    finally:
        await fleet.close()


async def test_stray_session_is_ended() -> None:
    (inner,) = sim_phones(None, 1)
    fleet, _ = make_fleet([inner])
    await fleet.start()
    try:
        await inner.start_session(new_lease_id(), new_nonce_hex(), MINER.hotkey_ss58)
        assert inner.agent.open_lease_id is not None
        await fleet.check_all()
        assert inner.agent.open_lease_id is None
    finally:
        await fleet.close()


async def test_answer_nonce() -> None:
    (inner,) = sim_phones(None, 1)
    flaky = FlakyPhone(inner)
    fleet, _ = make_fleet([flaky])
    await fleet.start()
    try:
        phone = fleet.phones[0]
        assert phone.device_pub is not None
        nonce = new_nonce_hex()
        req = SignNonce(req_id="x", device_pub=phone.device_pub, nonce=nonce, validator_hotkey=VALIDATOR_A.hotkey_ss58)
        answer = await fleet.answer_nonce(req, 2.0)
        assert answer.signature is not None and answer.error is None
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        leaf = x509.load_der_x509_certificate(phone.identity_chain[0])
        spki = leaf.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        assert verify_nonce_signature(spki, nonce, VALIDATOR_A.hotkey_ss58, phone.device_pub, b64d(answer.signature))
        flaky.down = True
        failed = await fleet.answer_nonce(req, 2.0)
        assert failed.signature is None and failed.error is not None and failed.error.startswith("device_error")
        phone.state = PhoneState.LOST
        assert (await fleet.answer_nonce(req, 2.0)).error == "device_offline"
    finally:
        await fleet.close()


async def test_nonce_timeout() -> None:
    (inner,) = sim_phones(None, 1, nonce_drop_rate=1.0)
    fleet, _ = make_fleet([inner])
    await fleet.start()
    try:
        pub = fleet.phones[0].device_pub
        assert pub is not None
        req = SignNonce(req_id="x", device_pub=pub, nonce=new_nonce_hex(), validator_hotkey=VALIDATOR_A.hotkey_ss58)
        assert (await fleet.answer_nonce(req, 0.2)).error == "timeout"
    finally:
        await fleet.close()


async def test_one_validator_cannot_flood_a_phones_signer() -> None:
    """SEC-6: a validator gets one nonce signature at a time per phone and NONCES_PER_PROBE_INTERVAL per probe
    interval, whatever path its requests take; the rest is refused without asking the phone, and other validators
    are not affected."""
    (inner,) = sim_phones(None, 1)
    flaky = FlakyPhone(inner)
    fleet = Fleet([flaky], miner_hotkey=MINER.hotkey_ss58, host=HOST_INFO, probe_interval_s=600)
    await fleet.start()
    signed: list[str] = []
    original = inner.sign_nonce

    async def counting(nonce_hex: str, validator_hotkey: str) -> bytes:
        signed.append(validator_hotkey)
        await asyncio.sleep(0.05)  # a StrongBox signature takes a while
        return await original(nonce_hex, validator_hotkey)

    inner.sign_nonce = counting  # type: ignore[method-assign]
    try:
        pub = fleet.phones[0].device_pub
        assert pub is not None

        def req(validator: str) -> SignNonce:
            return SignNonce(req_id="x", device_pub=pub, nonce=new_nonce_hex(), validator_hotkey=validator)

        burst = await asyncio.gather(*(fleet.answer_nonce(req(VALIDATOR_A.hotkey_ss58), 2.0) for _ in range(50)))
        assert sum(a.signature is not None for a in burst) == 1  # one at a time ...
        assert {a.error for a in burst if a.signature is None} == {"busy"}
        answers = [await fleet.answer_nonce(req(VALIDATOR_A.hotkey_ss58), 2.0) for _ in range(20)]
        assert sum(a.signature is not None for a in answers) == NONCES_PER_PROBE_INTERVAL - 1  # ... within a budget
        assert answers[-1].error == "rate_limited"
        assert signed.count(VALIDATOR_A.hotkey_ss58) == NONCES_PER_PROBE_INTERVAL
        other = await fleet.answer_nonce(req(VALIDATOR_B.hotkey_ss58), 2.0)
        assert other.signature is not None  # another validator's probe still gets through
    finally:
        await fleet.close()


def adb_phone(port: int) -> AdbPhone:
    """A fresh AdbPhone (as after a host restart) whose adb forwards to the fake agent's ``port``."""
    timeouts = AdbPhoneTimeouts(action_s=2.0, agent_s=2.0, session_s=2.0, attest_s=2.0, status_s=1.0, adb_s=2.0)
    return AdbPhone(SERIAL, adb=Adb(SERIAL, runner=FakeAdb(port=port)), timeouts=timeouts)


async def test_an_adb_phones_first_identity_is_pinned_across_restarts(tmp_path: Path) -> None:
    """INC-DT-9: the host pins an adb phone's first enrolled identity (keyed by the SHA-256 of its serial). After a
    restart an app that answers first on the agent's socket name with an identity of its own is not enrolled: the
    phone stays pending and is enrolled with its pinned identity once its agent answers. Only the operator's
    re-enroll replaces the pin."""
    agent = FakeAgent()
    port = await agent.listen()
    pin_key = hashlib.sha256(SERIAL.encode()).hexdigest()
    try:
        async with MinerStore(tmp_path / "miner.sqlite3") as store:
            first = Fleet([adb_phone(port)], miner_hotkey=MINER.hotkey_ss58, host=HOST_INFO, pins=store)
            await first.start()
            assert first.phones[0].device_pub == DEVICE_PUB and await store.pinned_identity(pin_key) == DEVICE_PUB
            await first.close()

            agent.squat()  # the host restarts while the agent is down and an app holds its socket name
            fleet = Fleet([adb_phone(port)], miner_hotkey=MINER.hotkey_ss58, host=HOST_INFO, pins=store)
            await fleet.start()
            (phone,) = fleet.phones
            assert phone.state is PhoneState.PENDING and phone.device_pub is None
            agent.overrides.clear()  # the agent is back
            await agent.drop_connections()
            await fleet.check_all()
            assert phone.state is PhoneState.READY and phone.device_pub == DEVICE_PUB
            await fleet.close()

            agent.squat()  # say a factory reset gave the phone a new K_id: the operator re-enrolls it
            fleet = Fleet([adb_phone(port)], miner_hotkey=MINER.hotkey_ss58, host=HOST_INFO, pins=store,
                          reenroll={f"adb:{SERIAL}"})
            await fleet.start()
            assert fleet.phones[0].device_pub == SQUATTER_PUB and await store.pinned_identity(pin_key) == SQUATTER_PUB
            await fleet.close()
    finally:
        await agent.stop()


async def test_nonce_admission_holds_the_signing_slot_until_released() -> None:
    """INC-SEC-6: a link admits or refuses a request inline, without waiting; an admitted request holds the
    validator's signing slot for the phone (the next one is busy, another validator's is not) until it is given
    back, and an unknown or offline phone is refused before any budget is spent."""
    (inner,) = sim_phones(None, 1)
    fleet = Fleet([inner], miner_hotkey=MINER.hotkey_ss58, host=HOST_INFO, probe_interval_s=600)
    await fleet.start()
    try:
        phone = fleet.phones[0]
        assert phone.device_pub is not None

        def req(validator: str, device_pub: str = phone.device_pub or "") -> SignNonce:
            return SignNonce(req_id="x", device_pub=device_pub, nonce=new_nonce_hex(), validator_hotkey=validator)

        first = req(VALIDATOR_A.hotkey_ss58)
        assert fleet.admit_nonce(first) is None
        assert fleet.admit_nonce(req(VALIDATOR_A.hotkey_ss58)) == "busy"
        assert fleet.admit_nonce(req(VALIDATOR_B.hotkey_ss58)) is None
        signed = await fleet.sign_nonce(first, 2.0)
        assert signed.signature is not None and fleet.admit_nonce(req(VALIDATOR_A.hotkey_ss58)) == "busy"
        fleet.release_nonce(first)
        assert fleet.admit_nonce(req(VALIDATOR_A.hotkey_ss58)) is None  # its second token of four
        assert fleet.admit_nonce(req(VALIDATOR_A.hotkey_ss58, "ef" * 32)) == "unknown_device"
        phone.state = PhoneState.LOST
        assert fleet.admit_nonce(req(VALIDATOR_B.hotkey_ss58)) == "device_offline"
    finally:
        await fleet.close()
