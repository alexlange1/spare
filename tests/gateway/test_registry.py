"""Registry unit tests: the duplicate rule looks only at phones sharing a device_id, re-evaluating every phone
happens once per attestation period, not on every tick, admission needs a recent liveness proof, revoked certificates
withdraw phones, and bundles waiting for their anchor cost no chain reads."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from spare.attestation.bundle import AttestedFacts, BundleVerdict, IdentityVerdict
from spare.attestation.chain import ChainKind
from spare.attestation.status import StatusList
from spare.gateway import registry as registry_module
from spare.gateway.registry import Device, Registry
from spare.protocol.attest import AttestationBundle, anchor_block
from spare.protocol.common import b64e
from spare.protocol.devices import DeviceAnnouncement, DeviceSpec, DeviceStatus, HostInfo, ScreenInfo, SecurityLevel
from spare.protocol.status import RejectReason

HOTKEY = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
APB = 100
WINDOW_MS = 60_000
FACTS = AttestedFacts(manufacturer="Google", brand="google", model="Pixel 8a", model_slug="pixel-8a",
                      os_version=160000, android_release="16", sdk_int=36, os_patch_level=202611,
                      security_level=SecurityLevel.TEE, identity_rkp=True, serial_rkp=True)
SPEC = DeviceSpec(manufacturer="Google", brand="google", model="Pixel 8a", model_slug="pixel-8a", android_release="16",
                  sdk_int=36, os_patch_level=202611, security_level=SecurityLevel.TEE,
                  screen=ScreenInfo(width=1080, height=2400, density_dpi=420))


def _device(pub: str, device_id: str) -> Device:
    identity = IdentityVerdict(ok=True, reasons=(), shadow_reasons=(), findings=(), chain_fingerprint="f",
                               miner_hotkey=HOTKEY, identity_spki_der=b"spki", device_pub=pub, kind=ChainKind.RKP,
                               root_label="spare-sim", cert_serials=(), manufacturer="Google", brand="google",
                               model="Pixel 8a", security_level=SecurityLevel.TEE, flags=())
    verdict = BundleVerdict(ok=True, reasons=(), shadow_reasons=(), violations=(), device_pub=pub, miner_hotkey=HOTKEY,
                            attest_period=1, device_id=device_id, identity_spki_der=b"spki", facts=FACTS,
                            cert_serials=(), flags=())
    announcement = DeviceAnnouncement(device_pub=pub, spec=SPEC, host=HostInfo(country="DE"),
                                      status=DeviceStatus.AVAILABLE, identity_chain=[b64e(b"cert")] * 2)
    return Device(device_pub=pub, miner_hotkey=HOTKEY, announcement=announcement, conn_id=1, identity=identity,
                  owned=True, verdicts={1: verdict}, alive_ms=1_000)


def _registry(devices: list[Device], *, clock: Callable[[], int] = lambda: 1_000, chain: object = None,
              status_list: Callable[[], StatusList | None] = lambda: None, config: object = None) -> Registry:
    registry = Registry(chain, clock, status_list, attest_period_blocks=APB,  # type: ignore[arg-type]
                        price_uusd_per_min=1, offline_ttl_ms=60_000, liveness_window_ms=WINDOW_MS,
                        config=config)  # type: ignore[arg-type]
    for device in devices:
        registry._devices[device.device_pub] = device  # noqa: SLF001 - phones as the hub would leave them
        registry._index(device)  # noqa: SLF001
    return registry


def test_a_period_pass_costs_linear_time(monkeypatch: pytest.MonkeyPatch) -> None:
    n = 2_000
    devices = [_device(f"{i:064x}", f"{i:064x}") for i in range(n)]
    clone = _device("f" * 64, f"{7:064x}")  # the same device_id as phone 7
    registry = _registry([*devices, clone])
    lookups = 0
    best_verdict = Device.best_verdict

    def counting(self: Device, current_period: int) -> BundleVerdict | None:
        nonlocal lookups
        lookups += 1
        return best_verdict(self, current_period)

    monkeypatch.setattr(Device, "best_verdict", counting)
    registry.refresh(APB)  # attestation period 1 starts: every phone is evaluated once
    assert len(registry.online()) == n
    assert RejectReason.DUPLICATE.value in clone.reasons and not clone.admitted
    assert lookups < 20 * n  # comparing every phone with every other one took n * n lookups
    evaluated: list[str] = []
    monkeypatch.setattr(registry, "_evaluate", lambda device: evaluated.append(device.device_pub))
    registry.refresh(APB + 50)  # same period: nothing to re-evaluate
    assert evaluated == []


def test_a_withdrawn_keeper_lets_the_clone_serve_at_once() -> None:
    keeper, clone = _device("a" * 64, "d" * 64), _device("b" * 64, "d" * 64)
    registry = _registry([keeper, clone])
    registry.refresh(APB)
    assert keeper.admitted is not clone.admitted
    first, second = (keeper, clone) if keeper.admitted else (clone, keeper)
    registry.gone(1, first.device_pub)
    assert not first.admitted and second.admitted  # no wait for the next period pass


class Clock:
    def __init__(self, now: int = 1_000) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


def test_admission_needs_a_liveness_proof_within_the_window() -> None:
    """INC-ECO-2: admitted time (availability) was credited on the host's word alone."""
    clock = Clock()
    phone = _device("a" * 64, "d" * 64)
    phone.alive_ms = None
    registry = _registry([phone], clock=clock)
    registry.refresh(APB)
    assert not phone.admitted and "no_liveness" in phone.reasons
    registry.mark_alive(phone.device_pub, clock.now)
    assert phone.admitted and registry.available_set() == [phone.device_pub]
    clock.now += WINDOW_MS
    registry.check_liveness()
    assert phone.admitted  # the proof is exactly as old as the window allows
    clock.now += 1
    registry.check_liveness()
    assert not phone.admitted and "no_liveness" in phone.reasons and registry.available_set() == []
    registry.mark_alive(phone.device_pub, clock.now - 2 * WINDOW_MS)  # an older proof changes nothing
    assert not phone.admitted
    registry.mark_alive(phone.device_pub, clock.now)
    assert phone.admitted


def test_only_the_socket_that_holds_a_phone_takes_it_offline() -> None:
    """INC-SEC-1: Registry.gone says whether the phone was on the socket, so the hub touches leases only then. A phone
    that went offline needs a new proof, and an offline phone takes none."""
    phone = _device("a" * 64, "d" * 64)
    registry = _registry([phone])
    registry.refresh(APB)
    assert not registry.gone(2, phone.device_pub) and not registry.gone(1, "b" * 64)
    assert phone.admitted and phone.conn_id == 1 and phone.alive_ms == 1_000
    assert registry.gone(1, phone.device_pub)
    assert not phone.admitted and phone.conn_id is None and phone.alive_ms is None
    registry.mark_alive(phone.device_pub, 1_000)  # e.g. an answer that arrived late
    assert phone.alive_ms is None


def _listing(*serials: str) -> StatusList:
    entries = {serial: {"status": "REVOKED"} for serial in serials}
    return StatusList.parse(json.dumps({"entries": entries}).encode(), fetched_at=datetime.now(UTC), source="test")


async def test_a_new_status_list_withdraws_phones_whose_certificates_it_lists() -> None:
    """DT2-2: an ok verdict stood for its period whatever a new status list said, so validators excluded a phone the
    gateway still rented out."""
    lists = [_listing("5ca1ab1e")]
    phone, clone = _device("a" * 64, "d" * 64), _device("b" * 64, "d" * 64)
    registry = _registry([phone, clone], status_list=lambda: lists[-1])
    registry.refresh(APB)
    keeper, other = (phone, clone) if phone.admitted else (clone, phone)
    keeper.verdicts[1] = replace(keeper.verdicts[1], cert_serials=("1", "a1b2"))
    assert keeper.admitted and not other.admitted
    lists.append(_listing("5ca1ab1e", "a1b2"))
    await registry.reverify(stale_status_list=True)
    verdict = keeper.verdicts[1]
    assert not verdict.ok and verdict.reasons == (RejectReason.REVOKED,) and verdict.device_id is None
    assert not keeper.admitted and registry.online() == [other]  # the duplicate it kept out serves now


def test_a_revoked_current_bundle_does_not_fall_back_to_the_previous_period() -> None:
    phone = _device("a" * 64, "d" * 64)
    revoked = replace(phone.verdicts[1], ok=False, reasons=(RejectReason.REVOKED,), device_id=None, attest_period=2)
    phone.verdicts[2] = revoked
    registry = _registry([phone])
    registry.refresh(2 * APB)  # period 2: its bundle was refused as revoked; period 1's ok verdict is still kept
    assert phone.best_verdict(2) is None and not phone.admitted and "no_verified_bundle" in phone.reasons
    phone.verdicts[2] = replace(revoked, reasons=(RejectReason.ANCHOR,))
    assert phone.best_verdict(2) is phone.verdicts[1]  # other refusals still fall back (a bundle lasts 2 periods)


class CountingChain:
    def __init__(self) -> None:
        self.head_reads = 0

    async def current_block(self) -> int:
        self.head_reads += 1
        return 0

    async def block_hash(self, block: int) -> str:
        return "ab" * 32

    async def block_timestamp_ms(self, block: int) -> int:
        return 1_000


def _bundle(device_pub: str, period: int) -> AttestationBundle:
    return AttestationBundle(miner_hotkey=HOTKEY, device_pub=device_pub, attest_period=period,
                             anchor_block=anchor_block(period, APB), anchor_block_hash="ab" * 32,
                             identity_chain=[b64e(b"cert")] * 2, serial_chain=[b64e(b"cert")] * 2,
                             identity_sig=b64e(b"sig"), host=HostInfo(country="DE"), created_ms=1)


async def test_bundles_waiting_for_their_anchor_cost_no_chain_reads(monkeypatch: pytest.MonkeyPatch) -> None:
    """ROB2-2: every bundle waiting for the next period's anchor cost a head read and an O(n) offline sweep on every
    reverify pass, so 512 harvested device_pubs made a hotkey worth 100 head reads a second."""
    verified: list[str] = []

    def verify(bundle: AttestationBundle, **_kwargs: object) -> BundleVerdict:
        verified.append(bundle.device_pub)
        return BundleVerdict(ok=True, reasons=(), shadow_reasons=(), violations=(), device_pub=bundle.device_pub,
                             miner_hotkey=HOTKEY, attest_period=bundle.attest_period, device_id=bundle.device_pub,
                             identity_spki_der=b"spki", facts=FACTS, cert_serials=(), flags=())

    monkeypatch.setattr(registry_module, "verify_bundle", verify)
    chain = CountingChain()
    devices = [_device(f"{i:064x}", f"{i:064x}") for i in range(2_000)]
    registry = _registry(devices, chain=chain, status_list=StatusList.disabled_list, config=object())
    registry.refresh(APB)  # attestation period 1; every phone pushes its bundle for period 2
    for device in devices:
        assert await registry.add_bundle(1, _bundle(device.device_pub, 2)) is None
    started = time.perf_counter()
    for _ in range(10):
        await registry.reverify()
    assert chain.head_reads == 0 and verified == [] and all(d.pending == {2} for d in devices)
    assert time.perf_counter() - started < 1.0
    registry.refresh(anchor_block(2, APB), anchor_block(2, APB))  # the attestation-period loop sees the anchor
    await registry.reverify()
    assert chain.head_reads == 0 and len(verified) == 2_000
    assert all(not d.pending and d.verdicts[2].ok for d in devices)


async def test_a_rejected_bundle_does_not_lift_a_revocation(monkeypatch: pytest.MonkeyPatch) -> None:
    """A second bundle for a revoked period, rejected for another reason, used to replace the REVOKED verdict; the
    phone then fell back to the previous period's ok verdict and was rented out again."""
    phone = _device("a" * 64, "d" * 64)
    registry = _registry([phone], chain=CountingChain(), status_list=StatusList.disabled_list, config=object())
    revoked = replace(phone.verdicts[1], ok=False, reasons=(RejectReason.REVOKED,), device_id=None, attest_period=2)
    phone.verdicts[2] = revoked
    phone.bundles[2] = _bundle(phone.device_pub, 2)
    phone.attempts[2] = 1
    registry.refresh(2 * APB, 2 * APB)
    assert not phone.admitted and phone.best_verdict(2) is None

    def verify(bundle: AttestationBundle, **_kwargs: object) -> BundleVerdict:
        return replace(revoked, reasons=(RejectReason.BAD_CHAIN,))

    monkeypatch.setattr(registry_module, "verify_bundle", verify)
    await registry.add_bundle(1, _bundle(phone.device_pub, 2).model_copy(update={"created_ms": 2}))
    assert phone.verdicts[2].reasons == (RejectReason.BAD_CHAIN, RejectReason.REVOKED)
    assert not phone.admitted and phone.best_verdict(2) is None

