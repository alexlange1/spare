"""SimPhone as a PhoneTransport: sessions, actions, frames, concurrency, reboots and the factory."""

from __future__ import annotations

import asyncio
import io
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography import x509
from PIL import Image

from spare.attestation.bundle import AnchorBlock, VerifierConfig, verify_bundle, verify_nonce_signature
from spare.attestation.roots import TrustAnchors
from spare.attestation.simca import SimCA
from spare.attestation.status import StatusList
from spare.config import Network, Settings, SimPhoneSpec
from spare.crypto import p256
from spare.phones.agent_client import AgentError, AgentTimeoutError
from spare.phones.sim import SimPhone, SimPhoneError, SimPhoneTimeouts, build_sim_phones
from spare.phones.sim.phone import SIM_CA_DIR
from spare.phones.transport import PhoneError, PhoneTransport
from spare.protocol.agent import ERR_INTERNAL
from spare.protocol.attest import AttestationBundle, anchor_block
from spare.protocol.common import b64e
from spare.protocol.devices import HostInfo
from spare.protocol.leases import (
    ActionError,
    ListElementsAction,
    OpenUrlAction,
    ScreenshotAction,
    TapAction,
)
from spare.protocol.receipts import ReceiptKind

HOTKEY = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
VALIDATOR = "5FLSigC9HGRKVhB9FiEo4Y3koPsNmBmLJbpXg2mp1hXcS59Y"
ANCHOR_HASH = "ab" * 32
GATEWAY_NONCE = "ef" * 32
LEASE = "ls_" + "3" * 24
DEV_GENESIS = "11" * 32


@pytest.fixture(scope="module")
def ca() -> SimCA:
    return SimCA.from_seed(b"spare-sim-phone-tests")


class Phones:
    def __init__(self, ca: SimCA) -> None:
        self.ca = ca
        self.built: list[SimPhone] = []

    def make(self, *specs: SimPhoneSpec, state_dir: Path | None = None,
             timeouts: SimPhoneTimeouts | None = None) -> list[SimPhone]:
        phones = build_sim_phones(specs or (SimPhoneSpec(index=0, action_latency_ms=0),), state_dir, ca=self.ca,
                                  timeouts=timeouts)
        self.built.extend(phones)
        return phones

    def one(self, spec: SimPhoneSpec | None = None, **kwargs: object) -> SimPhone:
        return self.make(spec or SimPhoneSpec(index=0, action_latency_ms=0), **kwargs)[0]  # type: ignore[arg-type]


@pytest.fixture
async def phones(ca: SimCA) -> AsyncIterator[Phones]:
    rig = Phones(ca)
    yield rig
    for phone in rig.built:
        await phone.close()


async def in_session(phone: SimPhone) -> None:
    await phone.identity_chain(HOTKEY)
    await phone.start_session(LEASE, GATEWAY_NONCE, HOTKEY)


# ---------------------------------------------------------------------------------------------- description


async def test_is_a_phone_transport(phones: Phones) -> None:
    phone = phones.one(SimPhoneSpec(index=7))
    assert isinstance(phone, PhoneTransport)
    assert phone.transport_id == "sim:7"
    await phone.open()
    await phone.open()  # idempotent
    spec = await phone.spec()
    assert (spec.model, spec.model_slug, spec.sdk_int, spec.os_patch_level) == ("Pixel 8a", "pixel-8a", 36, 202611)
    caps = await phone.capabilities()
    assert caps.device_owner and caps.id_attestation and not caps.strongbox
    assert caps.extra["simulated"] == "true"
    assert (caps.extra["headless_system_user"], caps.extra["multi_user"]) == ("false", "true")


async def test_health_reports_status(phones: Phones) -> None:
    phone = phones.one()
    health = await phone.health()
    assert health.online and health.boot_id == phone.agent.boot_id and health.open_lease_id is None
    assert health.charging and health.battery_pct is not None


async def test_announced_spec_and_bundle_verify(phones: Phones, ca: SimCA) -> None:
    phone = phones.one()
    identity_chain = await phone.identity_chain(HOTKEY)
    assert await phone.identity_chain(HOTKEY) == identity_chain  # enrolls once
    proof = await phone.serial_attestation(ANCHOR_HASH, HOTKEY)
    settings = Settings(network=Network.MOCK, trust_anchors="sim", status_list="none",
                        sim_root_spki_sha256=ca.root_spki_sha256)
    config = VerifierConfig.from_settings(settings, TrustAnchors.from_settings(settings, DEV_GENESIS))
    block = anchor_block(3, config.attest_period_blocks)
    device_pub = phone.agent.device_pub
    assert device_pub is not None
    bundle = AttestationBundle(
        miner_hotkey=HOTKEY, device_pub=device_pub, attest_period=3, anchor_block=block,
        anchor_block_hash=ANCHOR_HASH, identity_chain=[b64e(c) for c in identity_chain],
        serial_chain=[b64e(c) for c in proof.serial_chain], identity_sig=b64e(proof.identity_sig),
        host=HostInfo(country="DE"), created_ms=0)
    now = datetime.now(UTC)
    verdict = verify_bundle(bundle, config=config, anchor=AnchorBlock(block, ANCHOR_HASH, now), current_attest_period=3,
                            status_list=StatusList.disabled_list(now=now), announced_spec=await phone.spec())
    assert verdict.ok, verdict.reasons
    spki = p256.spki_der_of(x509.load_der_x509_certificate(identity_chain[0]).public_key())  # type: ignore[arg-type]
    signature = await phone.sign_nonce("12" * 32, VALIDATOR)
    assert verify_nonce_signature(spki, "12" * 32, VALIDATOR, device_pub, signature)


# ---------------------------------------------------------------------------------------------- sessions + actions


async def test_actions_need_a_session(phones: Phones) -> None:
    phone = phones.one()
    result = await phone.perform(ListElementsAction())
    assert result.error_code is ActionError.NOT_IN_SESSION
    assert issubclass(SimPhoneError, PhoneError)
    with pytest.raises(PhoneError, match="no open session"):
        await phone.frame()
    assert await phone.end_session(LEASE) is None
    await in_session(phone)
    assert await phone.frame()
    await phone.end_session(LEASE)
    with pytest.raises(PhoneError):
        await phone.frame()


async def test_full_session(phones: Phones) -> None:
    phone = phones.one()
    await phone.identity_chain(HOTKEY)
    start = await phone.start_session(LEASE, GATEWAY_NONCE, HOTKEY)
    assert start.body.kind is ReceiptKind.START
    assert (await phone.health()).open_lease_id == LEASE
    assert (await phone.perform(OpenUrlAction(url="https://example.org/session1"))).ok
    listed = await phone.perform(ListElementsAction())
    assert listed.elements is not None
    assert "https://example.org/session1" in [e.text for e in listed.elements]
    bar = next(e for e in listed.elements if e.resource_id.endswith(":id/url_bar"))
    tapped = await phone.perform(TapAction(ref=bar.ref))
    assert tapped.ok and tapped.tapped is not None
    shot = await phone.perform(ScreenshotAction(max_size=512))
    assert shot.screenshot is not None and max(shot.screenshot.width, shot.screenshot.height) == 512
    frame = Image.open(io.BytesIO(await phone.frame(max_size=300)))
    assert frame.format == "JPEG" and max(frame.size) == 300
    tick = await phone.tick(LEASE, 1)
    assert tick.body.seq == 1
    end = await phone.end_session(LEASE)
    assert end is not None and end.body.kind is ReceiptKind.END and end.body.seq == 2
    assert await phone.end_session(LEASE) is None  # idempotent
    assert (await phone.perform(ListElementsAction())).error_code is ActionError.NOT_IN_SESSION
    assert phone.screen.foreground_package is None


async def test_resume_session_after_a_host_restart(phones: Phones) -> None:
    phone = phones.one()
    await in_session(phone)
    await phone.close()  # the host stops; the phone keeps its key and the open session
    assert phone.agent.open_lease_id == LEASE
    assert (await phone.perform(TapAction(x=5, y=5))).error_code is ActionError.NOT_IN_SESSION
    assert not await phone.resume_session("ls_" + "4" * 24)  # not the lease the phone runs
    assert await phone.resume_session(LEASE)
    assert (await phone.perform(TapAction(x=5, y=5))).ok
    assert await phone.frame()
    assert (await phone.tick(LEASE, 1)).body.kind is ReceiptKind.TICK
    end = await phone.end_session(LEASE)
    assert end is not None and end.body.kind is ReceiptKind.END
    assert not await phone.resume_session(LEASE)  # nothing is open any more


async def test_resume_session_refuses_a_session_lost_to_a_reboot(phones: Phones) -> None:
    phone = phones.one()
    await in_session(phone)
    await phone.close()
    phone.agent.reboot()
    assert not await phone.resume_session(LEASE)
    assert (await phone.perform(TapAction(x=5, y=5))).error_code is ActionError.NOT_IN_SESSION


async def test_each_session_starts_from_a_fresh_user(phones: Phones) -> None:
    phone = phones.one()
    await in_session(phone)
    await phone.perform(OpenUrlAction(url="https://example.org/"))
    await phone.end_session(LEASE)
    await phone.start_session(LEASE, GATEWAY_NONCE, HOTKEY)
    listed = await phone.perform(ListElementsAction())
    assert listed.elements is not None
    assert "Browser" in [e.text for e in listed.elements]  # back on the launcher


async def test_action_latency_is_applied(phones: Phones) -> None:
    phone = phones.one(SimPhoneSpec(index=0, action_latency_ms=120))
    await in_session(phone)
    result = await phone.perform(ListElementsAction())
    assert result.ok and result.latency_ms >= 120


async def test_action_deadline(phones: Phones) -> None:
    phone = phones.one(SimPhoneSpec(index=0, action_latency_ms=400), timeouts=SimPhoneTimeouts(action_s=0.1))
    await in_session(phone)
    result = await phone.perform(TapAction(x=1, y=1))
    assert result.error_code is ActionError.TIMEOUT


async def test_caller_deadline_overrides_the_default(phones: Phones) -> None:
    phone = phones.one(SimPhoneSpec(index=0, action_latency_ms=300), timeouts=SimPhoneTimeouts(action_s=0.05))
    await in_session(phone)
    assert (await phone.perform(TapAction(x=1, y=1), timeout_s=2.0)).ok  # longer than the default
    started = time.monotonic()
    result = await phone.perform(TapAction(x=1, y=1), timeout_s=0.1)
    assert result.error_code is ActionError.TIMEOUT and "0.1 s" in (result.error or "")
    assert time.monotonic() - started < 0.25
    assert (await phone.perform(TapAction(x=1, y=1), timeout_s=0)).error_code is ActionError.TIMEOUT


async def test_frames_and_nonces_do_not_wait_behind_actions(phones: Phones) -> None:
    phone = phones.one(SimPhoneSpec(index=0, action_latency_ms=600))
    await in_session(phone)
    action = asyncio.create_task(phone.perform(ListElementsAction()))
    await asyncio.sleep(0.05)
    started = time.monotonic()
    await asyncio.gather(phone.frame(), phone.sign_nonce("34" * 32, VALIDATOR), phone.tick(LEASE, 1), phone.health())
    assert time.monotonic() - started < 0.4
    assert not action.done()
    assert (await action).ok


async def test_session_failures_surface_as_agent_errors(phones: Phones) -> None:
    phone = phones.one(SimPhoneSpec(index=0, session_fail_rate=1.0))
    await phone.identity_chain(HOTKEY)
    with pytest.raises(AgentError) as info:
        await phone.start_session(LEASE, GATEWAY_NONCE, HOTKEY)
    assert info.value.code == ERR_INTERNAL


async def test_dropped_nonces_time_out(phones: Phones) -> None:
    phone = phones.one(SimPhoneSpec(index=0, nonce_drop_rate=1.0), timeouts=SimPhoneTimeouts(agent_s=0.2))
    await phone.identity_chain(HOTKEY)
    with pytest.raises(AgentTimeoutError):
        await phone.sign_nonce("56" * 32, VALIDATOR)


# ---------------------------------------------------------------------------------------------- reboots


async def test_reboot_ends_the_session(phones: Phones) -> None:
    phone = phones.one()
    await in_session(phone)
    boot = (await phone.health()).boot_id
    phone.agent.reboot()
    health = await phone.health()  # reconnects transparently
    assert health.online and health.boot_id != boot and health.open_lease_id is None
    assert phone.boot_id == health.boot_id
    assert (await phone.perform(ListElementsAction())).error_code is ActionError.NOT_IN_SESSION
    with pytest.raises(SimPhoneError):
        await phone.frame()
    assert await phone.end_session(LEASE) is None


async def test_reboot_detected_by_the_next_action(phones: Phones) -> None:
    phone = phones.one()
    await in_session(phone)
    phone.agent.reboot()
    result = await phone.perform(ListElementsAction())
    assert result.error_code is ActionError.NOT_IN_SESSION


# ---------------------------------------------------------------------------------------------- factory


async def test_factory_persists_keys_and_the_ca(tmp_path: Path, phones: Phones) -> None:
    specs = (SimPhoneSpec(index=0), SimPhoneSpec(index=1))
    first = build_sim_phones(specs, tmp_path)
    pubs = []
    for phone in first:
        await phone.identity_chain(HOTKEY)
        pubs.append(phone.agent.device_pub)
        await phone.close()
    assert len(set(pubs)) == 2
    assert (tmp_path / SIM_CA_DIR / "root.crt.pem").exists()
    assert (tmp_path / "sim-0").is_dir() and (tmp_path / "sim-1").is_dir()
    again = build_sim_phones(specs, tmp_path)
    phones.built.extend(again)
    assert [p.agent.device_pub for p in again] == pubs
    assert SimCA.load(tmp_path / SIM_CA_DIR).root_spki_sha256 == SimCA.load_or_create(tmp_path / SIM_CA_DIR
                                                                                       ).root_spki_sha256


def test_factory_rejects_duplicate_indexes() -> None:
    with pytest.raises(ValueError, match="unique"):
        build_sim_phones([SimPhoneSpec(index=1), SimPhoneSpec(index=1)], None)


async def test_factory_without_state_dir(phones: Phones) -> None:
    [phone] = build_sim_phones([SimPhoneSpec(index=2, model="Pixel 9")], None)
    phones.built.append(phone)
    assert (await phone.spec()).model == "Pixel 9"
