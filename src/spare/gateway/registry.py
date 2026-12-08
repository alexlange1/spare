"""The gateway's view of every phone: announcements from the hub, attestation verdicts and admission.

A phone is **admitted** (rentable when idle) only while all of these hold:

1. its ``K_id`` chain verifies for the announcing miner hotkey (cached per chain fingerprint + hotkey) and
   names the announced ``device_pub``;
2. a bundle for the current or previous attestation period verifies, with the anchor block hash and timestamp
   read from the chain by the gateway itself;
3. the announced :class:`~spare.protocol.devices.DeviceSpec` equals the attested facts (manufacturer, brand,
   model, model slug, Android release, SDK level, patch level, security level);
4. no other phone with the same private ``device_id`` holds it: the **keeper** (the first phone ever admitted
   for that ``device_id``, persisted by the gateway across restarts) wins whenever it is otherwise admissible;
   another phone with that ``device_id`` is admitted only while no other one is admitted and the keeper is away
   (so a clone can neither block the original nor take its place after a reconnect or a gateway restart);
5. its host socket is connected and the host reports it ``available`` (or ``leased`` by our own lease).

The published allocation rule (ARCHITECTURE §7): among rentable phones that match the filter, take the one
idle the longest; ties go to the lowest ``SHA256(lease_id || device_pub)`` (ASCII concatenation). The
candidates (``device_pub|idle_since_ms``) are recorded in the leaf.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from ..attestation.bundle import (
    AnchorBlock,
    BundleVerdict,
    IdentityVerdict,
    VerifierConfig,
    verify_bundle,
    verify_identity_chain,
)
from ..attestation.chain import chain_fingerprint
from ..attestation.status import StatusList
from ..chain.adapter import ChainAdapter
from ..ledger.leaves import Candidate
from ..protocol.attest import AttestationBundle
from ..protocol.common import b64d, demand_class
from ..protocol.devices import DeviceAnnouncement, DeviceStatus, Offer
from ..protocol.status import RejectReason
from .util import Clock

log = logging.getLogger(__name__)

IDENTITY_CACHE_MAX = 10_000


class DeviceConflict(Exception):
    """A device_pub is live on another host socket (a hub protocol violation)."""


@dataclass(frozen=True)
class DeviceFilter:
    """What a renter asked for (``device_pub`` excludes the other fields)."""

    device_pub: str | None = None
    model: str | None = None
    country: str | None = None
    android_min: int | None = None


@dataclass
class Device:
    """One phone as the gateway sees it."""

    device_pub: str
    miner_hotkey: str
    announcement: DeviceAnnouncement
    conn_id: int | None
    identity: IdentityVerdict | None = None
    bundles: dict[int, AttestationBundle] = field(default_factory=dict)
    verdicts: dict[int, BundleVerdict] = field(default_factory=dict)
    lease_id: str | None = None
    idle_since_ms: int | None = None
    admitted: bool = False
    admitted_ms: int | None = None
    reasons: tuple[str, ...] = ()

    @property
    def model_slug(self) -> str:
        return self.announcement.spec.model_slug

    @property
    def demand_class(self) -> str:
        return demand_class(self.model_slug)

    @property
    def country(self) -> str:
        return self.announcement.host.country

    @property
    def android_major(self) -> int:
        try:
            return int(self.announcement.spec.android_release.split(".")[0])
        except ValueError:
            return 0

    def best_verdict(self, current_period: int) -> BundleVerdict | None:
        """The ok verdict for the current period, else for the previous one."""
        for period in (current_period, current_period - 1):
            verdict = self.verdicts.get(period)
            if verdict is not None and verdict.ok:
                return verdict
        return None

    @property
    def identity_spki_der(self) -> bytes | None:
        return self.identity.identity_spki_der if self.identity is not None else None


def allocation_key(lease_id: str, device: Device) -> tuple[int, bytes]:
    """Sort key of the published allocation rule: longest idle first, then lowest SHA256(lease_id||device_pub)."""
    idle = device.idle_since_ms if device.idle_since_ms is not None else 0
    return idle, hashlib.sha256((lease_id + device.device_pub).encode("ascii")).digest()


class Registry:
    """In-memory device registry (rebuilt from host announcements after a restart)."""

    def __init__(self, chain: ChainAdapter, clock: Clock, status_list: Callable[[], StatusList | None], *,
                 attest_period_blocks: int, price_uusd_per_min: int, config: VerifierConfig | None = None) -> None:
        self._chain = chain
        self._config = config
        self._attest_period_blocks = attest_period_blocks
        self._clock = clock
        self._status_list = status_list
        self._price = price_uusd_per_min
        self._devices: dict[str, Device] = {}
        self._identity_cache: dict[tuple[str, str], IdentityVerdict] = {}
        self._attest_period = 0
        self._keepers: dict[str, tuple[str, int]] = {}  # device_id -> (device_pub, since_ms)
        self._new_keepers: list[tuple[str, str, int]] = []

    def configure(self, config: VerifierConfig) -> None:
        """Set the attestation verifier (built at startup from the chain's genesis and the trust anchors)."""
        self._config = config

    def _verifier(self) -> VerifierConfig:
        if self._config is None:
            raise RuntimeError("the registry has no attestation verifier yet")
        return self._config

    # ------------------------------------------------------------------ keepers

    def load_keepers(self, rows: Iterable[tuple[str, str, int]]) -> None:
        """Restore the persisted ``(device_id, device_pub, since_ms)`` keepers (at startup, before hosts connect)."""
        for device_id, device_pub, since_ms in rows:
            self._keepers.setdefault(device_id, (device_pub, since_ms))

    def take_new_keepers(self) -> list[tuple[str, str, int]]:
        """Keepers chosen since the last call, for the caller to persist."""
        new, self._new_keepers = self._new_keepers, []
        return new

    def keeper_of(self, device_id: str) -> str | None:
        keeper = self._keepers.get(device_id)
        return keeper[0] if keeper is not None else None

    # ------------------------------------------------------------------ queries

    @property
    def attest_period(self) -> int:
        return self._attest_period

    def get(self, device_pub: str) -> Device | None:
        return self._devices.get(device_pub)

    def devices(self) -> list[Device]:
        return list(self._devices.values())

    def online(self) -> list[Device]:
        """Admitted phones (connected, verified), leased or not."""
        return [d for d in self._devices.values() if d.admitted]

    def available_set(self) -> list[str]:
        """``device_pub`` s rentable or serving right now: the ledger's per-period available set."""
        return sorted(d.device_pub for d in self.online())

    def matches(self, device: Device, wanted: DeviceFilter) -> bool:
        if wanted.device_pub is not None:
            return device.device_pub == wanted.device_pub
        if wanted.model is not None and device.model_slug != wanted.model:
            return False
        if wanted.country is not None and device.country != wanted.country:
            return False
        return wanted.android_min is None or device.android_major >= wanted.android_min

    def rentable(self, wanted: DeviceFilter) -> list[Device]:
        """Admitted, idle, host-reported available phones matching ``wanted``."""
        return [d for d in self._devices.values()
                if d.admitted and d.lease_id is None and d.announcement.status is DeviceStatus.AVAILABLE
                and self.matches(d, wanted)]

    @staticmethod
    def allocate(lease_id: str, candidates: Iterable[Device]) -> tuple[Device, tuple[Candidate, ...]]:
        """Apply the published allocation rule. ``candidates`` must be non-empty."""
        pool = list(candidates)
        if not pool:
            raise ValueError("no candidates")
        chosen = min(pool, key=lambda d: allocation_key(lease_id, d))
        recorded = tuple(sorted((Candidate(d.device_pub, d.idle_since_ms or 0) for d in pool),
                                key=lambda c: c.entry))
        return chosen, recorded

    def offers(self, wanted: DeviceFilter) -> list[Offer]:
        """Admitted phones matching ``wanted`` as renter offers (idle ones first, longest idle first)."""
        out = []
        for d in sorted(self.online(), key=lambda d: (d.lease_id is not None, d.idle_since_ms or 0, d.device_pub)):
            if not self.matches(d, wanted):
                continue
            spec = d.announcement.spec
            leased = d.lease_id is not None or d.announcement.status is not DeviceStatus.AVAILABLE
            out.append(Offer(device_pub=d.device_pub, manufacturer=spec.manufacturer, model=spec.model,
                             model_slug=spec.model_slug, android_release=spec.android_release, country=d.country,
                             screen=spec.screen, price_uusd_per_min=self._price,
                             status=DeviceStatus.LEASED if leased else DeviceStatus.AVAILABLE,
                             idle_since_ms=None if leased else d.idle_since_ms))
        return out

    def relay_bundles(self) -> list[AttestationBundle]:
        """Latest bundles of connected phones for the current and previous attestation period."""
        wanted = (self._attest_period, self._attest_period - 1)
        out = [b for d in self._devices.values() if d.conn_id is not None
               for p, b in sorted(d.bundles.items()) if p in wanted]
        return sorted(out, key=lambda b: (b.device_pub, b.attest_period))

    # ------------------------------------------------------------------ host events

    def announce(self, conn_id: int, miner_hotkey: str, announcement: DeviceAnnouncement) -> Device:
        """Record an announcement on host socket ``conn_id``.

        Raises:
            DeviceConflict: the device_pub is live on another socket.
        """
        pub = announcement.device_pub
        device = self._devices.get(pub)
        if device is not None and device.conn_id is not None and device.conn_id != conn_id:
            raise DeviceConflict(f"device {pub} is live on another host socket")
        if device is None or device.miner_hotkey != miner_hotkey:
            device = Device(device_pub=pub, miner_hotkey=miner_hotkey, announcement=announcement, conn_id=conn_id)
            self._devices[pub] = device
        device.announcement = announcement
        device.conn_id = conn_id
        device.identity = self._identity(announcement, miner_hotkey)
        self._evaluate(device)
        return device

    def gone(self, conn_id: int, device_pub: str) -> None:
        device = self._devices.get(device_pub)
        if device is not None and device.conn_id == conn_id:
            device.conn_id = None
            self._evaluate(device)

    def disconnect(self, conn_id: int) -> list[Device]:
        """Mark every phone of a closed host socket offline. Returns them."""
        lost = [d for d in self._devices.values() if d.conn_id == conn_id]
        for device in lost:
            device.conn_id = None
            self._evaluate(device)
        return lost

    async def add_bundle(self, conn_id: int, bundle: AttestationBundle) -> BundleVerdict | None:
        """Verify and store a bundle pushed on ``conn_id`` (the caller checked socket ownership).

        Returns the verdict, or None when it could not be checked (no status list yet, anchor not produced).
        Chain failures propagate as :class:`~spare.chain.adapter.ChainError`.
        """
        device = self._devices.get(bundle.device_pub)
        if device is None or device.conn_id != conn_id:
            return None
        head = await self._chain.current_block()
        self._attest_period = max(self._attest_period, head // self._attest_period_blocks)
        if bundle.attest_period < self._attest_period - 1 or bundle.anchor_block > head:
            log.info("stale or future bundle ignored", extra={
                "event": "bundle_ignored", "device_pub": bundle.device_pub, "attest_period": bundle.attest_period})
            return None
        device.bundles[bundle.attest_period] = bundle
        status_list = self._status_list()
        if status_list is None:
            log.warning("no attestation status list yet; bundle kept unverified",
                        extra={"event": "bundle_deferred", "device_pub": bundle.device_pub})
            return None
        anchor = AnchorBlock(number=bundle.anchor_block, block_hash=await self._chain.block_hash(bundle.anchor_block),
                             timestamp=datetime.fromtimestamp(
                                 await self._chain.block_timestamp_ms(bundle.anchor_block) / 1000, UTC))
        verdict = verify_bundle(bundle, config=self._verifier(), anchor=anchor,
                                current_attest_period=self._attest_period, status_list=status_list,
                                now=datetime.fromtimestamp(self._clock() / 1000, UTC), identity=device.identity,
                                new_admission=not device.admitted)
        device.verdicts[bundle.attest_period] = verdict
        self._evaluate(device)
        return verdict

    # ------------------------------------------------------------------ leases

    def mark_leased(self, device_pub: str, lease_id: str) -> None:
        device = self._devices.get(device_pub)
        if device is not None and device.lease_id != lease_id:
            device.lease_id = lease_id
            self._evaluate(device)

    def mark_free(self, device_pub: str, lease_id: str, at_ms: int) -> None:
        device = self._devices.get(device_pub)
        if device is not None and device.lease_id == lease_id:
            device.lease_id = None
            device.idle_since_ms = at_ms
            self._evaluate(device)

    # ------------------------------------------------------------------ admission

    def refresh(self, attest_period: int) -> None:
        """Advance the attestation period, drop old bundles and re-evaluate every phone (admitted first)."""
        self._attest_period = max(self._attest_period, attest_period)
        keep = (self._attest_period, self._attest_period - 1)
        for device in self._devices.values():
            device.bundles = {p: b for p, b in device.bundles.items() if p in keep}
            device.verdicts = {p: v for p, v in device.verdicts.items() if p in keep}
        ordered = sorted(self._devices.values(), key=lambda d: (not d.admitted, d.admitted_ms or 0, d.device_pub))
        for device in ordered:
            self._evaluate(device)

    def _identity(self, announcement: DeviceAnnouncement, miner_hotkey: str) -> IdentityVerdict | None:
        try:
            chain = [b64d(c) for c in announcement.identity_chain]
        except ValueError:
            return None
        key = (chain_fingerprint(chain), miner_hotkey)
        verdict = self._identity_cache.get(key)
        if verdict is None:
            verdict = verify_identity_chain(chain, miner_hotkey=miner_hotkey, config=self._verifier())
            if len(self._identity_cache) >= IDENTITY_CACHE_MAX:
                self._identity_cache.clear()
            self._identity_cache[key] = verdict
        return verdict

    def _reasons(self, device: Device) -> list[str]:
        reasons = self._base_reasons(device)
        device_id = _device_id(device, self._attest_period)
        if device_id is not None and self._outranked(device, device_id):
            reasons.append(RejectReason.DUPLICATE.value)
        return reasons

    def _outranked(self, device: Device, device_id: str) -> bool:
        """True if another phone with the same ``device_id`` holds it: the keeper being back (otherwise
        admissible), or any admitted phone while this one is not the keeper."""
        keeper = self.keeper_of(device_id)
        for other in self._devices.values():
            if other.device_pub == device.device_pub or _device_id(other, self._attest_period) != device_id:
                continue
            if other.device_pub == keeper and not self._base_reasons(other):
                return True
            if other.admitted and keeper != device.device_pub:
                return True
        return False

    def _base_reasons(self, device: Device) -> list[str]:
        """Every admission reason except the duplicate rule."""
        reasons: list[str] = []
        if device.conn_id is None:
            reasons.append("offline")
        identity = device.identity
        if identity is None or not identity.ok:
            reasons.append("identity")
        elif identity.device_pub != device.device_pub:
            reasons.append(RejectReason.BUNDLE_SIG.value)
        verdict = device.best_verdict(self._attest_period)
        if verdict is None:
            reasons.append("no_verified_bundle")
        else:
            reasons += _spec_mismatch(device, verdict)
        status = device.announcement.status
        if status is DeviceStatus.LEASED and device.lease_id is None:
            reasons.append("host_status_leased")
        elif status not in (DeviceStatus.AVAILABLE, DeviceStatus.LEASED):
            reasons.append(f"host_status_{status.value}")
        return reasons

    def _evaluate(self, device: Device) -> None:
        reasons = self._reasons(device)
        admitted = not reasons
        newly_admitted = admitted and not device.admitted
        if newly_admitted:
            device.admitted_ms = self._clock()
            if device.lease_id is None:
                device.idle_since_ms = device.admitted_ms
            log.info("device admitted", extra={"event": "device_admitted", "device_pub": device.device_pub,
                                               "miner_hotkey": device.miner_hotkey})
        elif not admitted and device.admitted:
            log.info("device no longer admitted", extra={"event": "device_withdrawn", "device_pub": device.device_pub,
                                                         "reason": ",".join(reasons)})
        if reasons != list(device.reasons) and not admitted:
            log.debug("device not admitted", extra={"device_pub": device.device_pub, "reason": ",".join(reasons)})
        device.admitted = admitted
        device.reasons = tuple(reasons)
        if newly_admitted:
            self._claim(device)

    def _claim(self, device: Device) -> None:
        """Record a first keeper for the device's ``device_id``, and withdraw other admitted phones with it (the
        keeper came back). Their running leases are not touched."""
        device_id = _device_id(device, self._attest_period)
        if device_id is None:
            return
        if device_id not in self._keepers:
            assert device.admitted_ms is not None
            self._keepers[device_id] = (device.device_pub, device.admitted_ms)
            self._new_keepers.append((device_id, device.device_pub, device.admitted_ms))
        for other in self._devices.values():
            if other.admitted and other is not device and _device_id(other, self._attest_period) == device_id:
                self._evaluate(other)


def _device_id(device: Device, attest_period: int) -> str | None:
    verdict = device.best_verdict(attest_period)
    return verdict.device_id if verdict is not None else None


def _spec_mismatch(device: Device, verdict: BundleVerdict) -> list[str]:
    spec, facts = device.announcement.spec, verdict.facts
    pairs = (("manufacturer", spec.manufacturer, facts.manufacturer), ("brand", spec.brand, facts.brand),
             ("model", spec.model, facts.model), ("model_slug", spec.model_slug, facts.model_slug),
             ("android_release", spec.android_release, facts.android_release),
             ("sdk_int", spec.sdk_int, facts.sdk_int), ("os_patch_level", spec.os_patch_level, facts.os_patch_level),
             ("security_level", spec.security_level, facts.security_level))
    return [f"{RejectReason.MODEL_MISMATCH.value}:{name}" for name, announced, attested in pairs
            if attested is not None and announced != attested]
