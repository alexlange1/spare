"""Registry unit tests: the duplicate rule looks only at phones sharing a device_id, and re-evaluating every phone
happens once per attestation period, not on every tick."""

from __future__ import annotations

import pytest

from spare.attestation.bundle import AttestedFacts, BundleVerdict, IdentityVerdict
from spare.attestation.chain import ChainKind
from spare.gateway.registry import Device, Registry
from spare.protocol.common import b64e
from spare.protocol.devices import DeviceAnnouncement, DeviceSpec, DeviceStatus, HostInfo, ScreenInfo, SecurityLevel
from spare.protocol.status import RejectReason

HOTKEY = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
APB = 100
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
                  owned=True, verdicts={1: verdict})


def _registry(devices: list[Device]) -> Registry:
    registry = Registry(None, lambda: 1_000, lambda: None, attest_period_blocks=APB,  # type: ignore[arg-type]
                        price_uusd_per_min=1, offline_ttl_ms=60_000)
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
