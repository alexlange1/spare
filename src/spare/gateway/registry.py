"""The gateway's view of every phone: announcements from the hub, attestation verdicts and admission.

**Ownership.** A ``device_pub`` belongs to the host socket whose announcement proves it
(:func:`~spare.attestation.bundle.proves_ownership`): the ``K_id`` chain verifies for the announcing miner hotkey
(verdicts cached per chain fingerprint + hotkey, verified off the event loop) and its leaf key is that
``device_pub``. The enrollment challenge binds ``K_id`` to one hotkey, so nobody can prove another miner's phone.
An announcement that proves nothing never takes, blocks or redirects a ``device_pub``: it is kept for its socket
only, to show why the phone is not admitted, and dropped when that socket lets go of it. A proven announcement
replaces such a record. Two hotkeys can both prove one ``device_pub`` only with a leaked keybox; the live holder
then keeps it. An announcement whose socket closed while its chain was verified binds nothing, and a ``DeviceGone``
changes only a phone of the socket that sends it (:meth:`Registry.gone`).

A phone is **admitted** (rentable when idle) only while all of these hold:

1. it is owned (above);
2. a bundle for the current or previous attestation period verifies, with the anchor block hash and timestamp
   read from the chain by the gateway itself, and no bundle of the current period was refused as revoked;
3. the announced :class:`~spare.protocol.devices.DeviceSpec` names the attested device (manufacturer, brand, model,
   model slug). Android release, SDK and patch level change with every OTA update, so they are not compared:
   offers and the ``android_min`` filter take the release from the attestation;
4. no other phone with the same private ``device_id`` holds it: the **keeper** (the first phone ever admitted
   for that ``device_id``, persisted by the gateway across restarts) wins whenever it is otherwise admissible;
   another phone with that ``device_id`` is admitted only while no other one is admitted and the keeper is away
   (so a clone can neither block the original nor take its place after a reconnect or a gateway restart);
5. its host socket is connected and the host reports it ``available`` (or ``leased`` by our own lease);
6. the phone itself proved that it is alive within the liveness window (:meth:`Registry.mark_alive`: the gateway's
   own nonces, :mod:`spare.gateway.liveness`, and a lease's ``LeaseReady`` and accepted receipts).
   A phone announced again on a socket (after ``DeviceGone`` or a reconnect) needs a new proof, so a host cannot
   keep a phone that cannot sign admitted on its word alone.

**Bundles.** Only an owned phone's bundles are taken, only for the previous, current or next attestation period
and only with that period's anchor block (checked before any chain read). Once a period has an ``ok`` verdict
it stands, until a new status list lists one of its certificates (then it becomes a ``revoked`` rejection, as on
validators); a rejected bundle may be replaced up to :data:`MAX_BUNDLES_PER_PERIOD` times per period. A bundle
that cannot be checked yet (no status list, anchor not produced, chain unreachable) waits and is checked again by
:meth:`Registry.reverify`; one whose anchor block is beyond the head costs no chain read until the attestation-period
loop has moved the head past it. Verification runs on the attestation verifier's threads. Only bundles that
verified are relayed.

**Bounds.** At most :data:`~spare.protocol.hub.MAX_DEVICES_PER_HOST` announced phones per socket (the hub enforces
it); records of offline phones without a lease are dropped after ``offline_ttl_ms`` (:meth:`Registry.evict_offline`,
once per liveness tick; the keepers are persisted); the duplicate rule looks only at phones sharing a ``device_id``
(an index), and the full re-evaluation runs once per attestation period.

The published allocation rule (ARCHITECTURE §7): among rentable phones that match the filter, take the one
idle the longest; ties go to the lowest ``SHA256(lease_id || device_pub)`` (ASCII concatenation). The
candidates (``device_pub|idle_since_ms``) are recorded in the leaf.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime

from ..attestation.bundle import (
    BundleVerdict,
    IdentityVerdict,
    VerifierConfig,
    proves_ownership,
    verify_bundle,
)
from ..attestation.cache import AnchorCache, IdentityCache, run_verifier
from ..attestation.status import StatusList
from ..chain.adapter import ChainAdapter, ChainError
from ..ledger.leaves import Candidate
from ..protocol.attest import AttestationBundle, anchor_block
from ..protocol.common import b64d, demand_class
from ..protocol.devices import DeviceAnnouncement, DeviceStatus, Offer
from ..protocol.status import RejectReason
from .util import Clock

log = logging.getLogger(__name__)

MAX_BUNDLES_PER_PERIOD = 4  # different bundles verified per phone and attestation period


@dataclass(frozen=True)
class DeviceFilter:
    """What a renter asked for (``device_pub`` excludes the other fields)."""

    device_pub: str | None = None
    model: str | None = None
    country: str | None = None
    android_min: int | None = None


@dataclass
class Device:
    """One phone as the gateway sees it. ``owned``: the announcement proved the ``device_pub`` (module docstring)."""

    device_pub: str
    miner_hotkey: str
    announcement: DeviceAnnouncement
    conn_id: int | None
    identity: IdentityVerdict | None = None
    owned: bool = False
    bundles: dict[int, AttestationBundle] = field(default_factory=dict)  # the latest bundle per attestation period
    pending: set[int] = field(default_factory=set)  # periods whose bundle waits for verification
    attempts: dict[int, int] = field(default_factory=dict)  # different bundles taken per period
    verdicts: dict[int, BundleVerdict] = field(default_factory=dict)
    lease_id: str | None = None
    idle_since_ms: int | None = None
    offline_since_ms: int | None = None
    alive_ms: int | None = None  # the newest proof that the phone is alive, on its current socket
    admitted: bool = False
    admitted_ms: int | None = None
    reasons: tuple[str, ...] = ()
    device_ids: frozenset[str] = frozenset()  # device_ids of its ok verdicts (the registry's index)

    @property
    def model_slug(self) -> str:
        return self.announcement.spec.model_slug

    @property
    def demand_class(self) -> str:
        return demand_class(self.model_slug)

    @property
    def country(self) -> str:
        return self.announcement.host.country

    def best_verdict(self, current_period: int) -> BundleVerdict | None:
        """The ok verdict for the current period, else for the previous one; none once the current period's bundle
        was refused as revoked (a revoked key never falls back to an older bundle)."""
        current = self.verdicts.get(current_period)
        if current is not None and RejectReason.REVOKED in current.reasons:
            return None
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
    """In-memory device registry (rebuilt from host announcements after a restart).

    ``liveness_window_ms``: how old a phone's newest liveness proof may be for it to stay admitted (2 liveness
    intervals plus the clock tolerance, so one lost proof does not withdraw it)."""

    def __init__(self, chain: ChainAdapter, clock: Clock, status_list: Callable[[], StatusList | None], *,
                 attest_period_blocks: int, price_uusd_per_min: int, offline_ttl_ms: int, liveness_window_ms: int,
                 config: VerifierConfig | None = None) -> None:
        self._config = config
        self._attest_period_blocks = attest_period_blocks
        self._clock = clock
        self._status_list = status_list
        self._price = price_uusd_per_min
        self._offline_ttl_ms = offline_ttl_ms
        self._liveness_window_ms = liveness_window_ms
        self._devices: dict[str, Device] = {}
        self._by_device_id: dict[str, set[str]] = {}
        self._identities = IdentityCache()
        self._anchors = AnchorCache(chain)
        self._verifying: set[tuple[str, int]] = set()
        self._head = 0
        self._finalized = 0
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
        """``device_pub`` s admitted right now, idle or leased: each ledger tick credits them admitted time."""
        return sorted(d.device_pub for d in self.online())

    def android_release(self, device: Device) -> str:
        """The attested Android release (the announced one only while no bundle verified)."""
        verdict = device.best_verdict(self._attest_period)
        attested = verdict.facts.android_release if verdict is not None else None
        return attested or device.announcement.spec.android_release

    def matches(self, device: Device, wanted: DeviceFilter) -> bool:
        if wanted.device_pub is not None:
            return device.device_pub == wanted.device_pub
        if wanted.model is not None and device.model_slug != wanted.model:
            return False
        if wanted.country is not None and device.country != wanted.country:
            return False
        return wanted.android_min is None or _major(self.android_release(device)) >= wanted.android_min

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
                             model_slug=spec.model_slug, android_release=self.android_release(d), country=d.country,
                             screen=spec.screen, price_uusd_per_min=self._price,
                             status=DeviceStatus.LEASED if leased else DeviceStatus.AVAILABLE,
                             idle_since_ms=None if leased else d.idle_since_ms))
        return out

    def liveness_targets(self) -> list[Device]:
        """Owned phones on a connected socket: the gateway's liveness nonces go to those without a recent proof (a
        leased phone's receipts normally prove it, so it is asked only while its lease is starting or ending)."""
        return [d for d in self._devices.values()
                if d.owned and d.conn_id is not None and d.identity_spki_der is not None]

    def relay_bundles(self) -> list[AttestationBundle]:
        """Bundles that verified, of connected phones, for the current and previous attestation period."""
        out = []
        for device in self._devices.values():
            if not device.owned or device.conn_id is None:
                continue
            for period in (self._attest_period - 1, self._attest_period):
                verdict = device.verdicts.get(period)
                if verdict is not None and verdict.ok and period in device.bundles:
                    out.append(device.bundles[period])
        return sorted(out, key=lambda b: (b.device_pub, b.attest_period))

    # ------------------------------------------------------------------ host events

    async def announce(self, conn_id: int, miner_hotkey: str, announcement: DeviceAnnouncement, *,
                       live: Callable[[], bool] = lambda: True) -> Device | None:
        """Record an announcement made on host socket ``conn_id``.

        Returns the phone's record (``owned`` when the announcement proved the ``device_pub``), or None when the
        announcement was ignored: the socket is no longer ``live`` once the chain is verified (it closed or was
        replaced meanwhile), it proves nothing and the ``device_pub`` is owned or announced on another live socket,
        or it proves a ``device_pub`` that another hotkey holds live (a leaked keybox). A phone bound to another
        socket than before needs a new liveness proof. Never raises for bad input and never blocks anyone.
        """
        pub = announcement.device_pub
        identity = await self._identities.verdict([b64d(c) for c in announcement.identity_chain],
                                                  miner_hotkey=miner_hotkey, config=self._verifier())
        if not live():  # nothing below awaits, so a record is bound only to a socket that is still there
            return None
        owned = proves_ownership(identity, pub)
        existing = self._devices.get(pub)
        if owned:
            if (existing is not None and existing.owned and existing.miner_hotkey != miner_hotkey
                    and existing.conn_id is not None):
                log.warning("two hotkeys prove one device_pub", extra={"event": "device_pub_contested",
                                                                     "device_pub": pub, "miner_hotkey": miner_hotkey})
                return None
            keep = existing is not None and existing.owned and existing.miner_hotkey == miner_hotkey
        else:
            if existing is not None and (existing.owned or existing.conn_id not in (None, conn_id)):
                return None
            keep = existing is not None and existing.miner_hotkey == miner_hotkey
        if keep:
            assert existing is not None
            device = existing
        else:
            device = Device(device_pub=pub, miner_hotkey=miner_hotkey, announcement=announcement, conn_id=conn_id,
                            owned=owned)
            self._replace(existing, device)
        if device.conn_id != conn_id:
            device.alive_ms = None  # announced on another socket than its proof: it proves itself again
        device.announcement, device.conn_id, device.identity = announcement, conn_id, identity
        device.offline_since_ms = None
        self._evaluate(device)
        return device

    def gone(self, conn_id: int, device_pub: str) -> bool:
        """The host of socket ``conn_id`` reports ``device_pub`` gone. Returns True if the phone was on that socket
        (an owned phone goes offline, an unproven record is dropped); False if another socket or nobody holds it,
        and then nothing changes."""
        device = self._devices.get(device_pub)
        if device is None or device.conn_id != conn_id:
            return False
        self._went_offline(device)
        return True

    def disconnect(self, conn_id: int) -> list[Device]:
        """Mark every phone of a closed host socket offline (idempotent). Returns them."""
        lost = [d for d in self._devices.values() if d.conn_id == conn_id]
        for device in lost:
            self._went_offline(device)
        return lost

    def _went_offline(self, device: Device) -> None:
        """An owned phone stays (for a reconnect within the TTL); an unproven record goes at once."""
        if not device.owned:
            self._remove(device)
            return
        device.conn_id = None
        device.alive_ms = None
        device.offline_since_ms = self._clock()
        self._evaluate(device)

    def mark_alive(self, device_pub: str, now_ms: int) -> None:
        """``device_pub`` proved at ``now_ms`` that it is alive: it signed one of the gateway's liveness nonces, or
        its lease's ``LeaseReady`` or a receipt was accepted. Admission needs a proof within the liveness window.
        Ignored for a phone that is unknown, unproven or offline (a reconnect needs a proof of its own)."""
        device = self._devices.get(device_pub)
        if device is None or not device.owned or device.conn_id is None:
            return
        if device.alive_ms is None or now_ms > device.alive_ms:
            device.alive_ms = now_ms
            if not device.admitted:
                self._evaluate(device)

    def check_liveness(self) -> None:
        """Withdraw the admitted phones whose newest liveness proof left the window (each liveness tick)."""
        cutoff = self._clock() - self._liveness_window_ms
        for device in [d for d in self._devices.values()
                       if d.admitted and (d.alive_ms is None or d.alive_ms < cutoff)]:
            self._evaluate(device)

    async def add_bundle(self, conn_id: int, bundle: AttestationBundle) -> BundleVerdict | None:
        """Take a bundle pushed on ``conn_id`` and verify it (or keep it waiting, see the module docstring).

        Returns the phone's verdict for the bundle's period, or None when there is none (yet). Never raises.
        """
        device = self._devices.get(bundle.device_pub)
        if device is None or not device.owned or device.conn_id != conn_id:
            return None
        period = bundle.attest_period
        if (bundle.anchor_block != anchor_block(period, self._attest_period_blocks)
                or not self._attest_period - 1 <= period <= self._attest_period + 1):
            log.info("bundle outside the attestation window ignored", extra={
                "event": "bundle_ignored", "device_pub": bundle.device_pub, "attest_period": period})
            return None
        verdict = device.verdicts.get(period)
        if device.bundles.get(period) == bundle or (verdict is not None and verdict.ok):
            return verdict  # the same bundle again, or the period already verified: an ok verdict stands
        if device.attempts.get(period, 0) >= MAX_BUNDLES_PER_PERIOD:
            log.info("too many bundles for one period", extra={"event": "bundle_ignored",
                                                               "device_pub": bundle.device_pub,
                                                               "attest_period": period})
            return verdict
        device.attempts[period] = device.attempts.get(period, 0) + 1
        device.bundles[period] = bundle
        device.pending.add(period)
        return await self._verify(device, period)

    async def _verify(self, device: Device, period: int) -> BundleVerdict | None:
        """Verify ``device``'s waiting bundle of ``period`` if it can be checked now; None if it keeps waiting (an
        anchor block beyond the head costs no chain read: the attestation-period loop moves the head)."""
        key = (device.device_pub, period)
        status_list = self._status_list()
        if key in self._verifying or status_list is None:
            return device.verdicts.get(period)
        bundle = device.bundles[period]
        if bundle.anchor_block > self._head:
            return None
        self._verifying.add(key)
        try:
            anchor = await self._anchors.anchor(bundle.anchor_block, final=bundle.anchor_block <= self._finalized)
            verdict = await run_verifier(
                verify_bundle, bundle, config=self._verifier(), anchor=anchor,
                current_attest_period=self._attest_period, status_list=status_list,
                now=datetime.fromtimestamp(self._clock() / 1000, UTC), identity=device.identity,
                new_admission=not device.admitted)
        except ChainError as exc:
            log.warning("cannot verify a bundle now: %s", type(exc).__name__,
                        extra={"event": "bundle_chain_error", "device_pub": device.device_pub})
            return None
        finally:
            self._verifying.discard(key)
        if self._devices.get(device.device_pub) is not device or device.bundles.get(period) is not bundle:
            return verdict  # the phone was replaced or sent another bundle meanwhile
        previous = device.verdicts.get(period)
        if (previous is not None and RejectReason.REVOKED in previous.reasons and not verdict.ok
                and RejectReason.REVOKED not in verdict.reasons):
            # A revocation stands for its period unless a bundle verifies: another rejected bundle (a junk serial
            # chain, say) must not bring back the fallback to the previous period's verdict.
            verdict = replace(verdict, reasons=(*verdict.reasons, RejectReason.REVOKED))
        device.pending.discard(period)
        device.verdicts[period] = verdict
        self._index(device)
        self._evaluate(device)
        return verdict

    async def reverify(self, *, stale_status_list: bool = False) -> None:
        """Verify the bundles that wait (each attestation-period tick and after a status-list refresh). With
        ``stale_status_list`` (a new status list arrived), ok verdicts with a certificate on it become ``revoked``
        rejections (:meth:`_revoke_listed`), and bundles rejected only for a stale list are checked again."""
        if stale_status_list:
            self._revoke_listed()
        for device in list(self._devices.values()):
            if not device.owned or device.conn_id is None:
                continue
            if stale_status_list:
                device.pending |= {p for p, v in device.verdicts.items()
                                   if v.reasons == (RejectReason.STATUS_LIST_STALE,) and p in device.bundles}
            for period in sorted(device.pending):
                await self._verify(device, period)

    def _revoke_listed(self) -> None:
        """Turn every ok verdict whose certificates the current status list names into a ``revoked`` rejection, as
        validators do: the phone is withdrawn (its running lease is not touched) and does not fall back to an older
        bundle."""
        status_list = self._status_list()
        if status_list is None:
            return
        for device in list(self._devices.values()):
            revoked = {period: replace(verdict, ok=False, reasons=(RejectReason.REVOKED,), device_id=None)
                       for period, verdict in device.verdicts.items()
                       if verdict.ok and status_list.revoked_among(verdict.cert_serials)}
            if not revoked:
                continue
            log.warning("a verified bundle's certificate was revoked", extra={
                "event": "device_revoked", "device_pub": device.device_pub, "miner_hotkey": device.miner_hotkey})
            freed = device.device_ids
            device.verdicts.update(revoked)
            self._index(device)
            self._evaluate(device)
            for device_id in freed:  # a phone it kept out as a duplicate may be admitted now
                for other in self._same_device_id(device, device_id):
                    self._evaluate(other)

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

    def refresh(self, head: int, finalized: int | None = None) -> None:
        """Advance to chain ``head`` (and ``finalized``). Only a new attestation period costs more than O(1): it drops
        older bundles and re-evaluates every phone (admitted first)."""
        self._head = max(self._head, head)
        if finalized is not None:
            self._finalized = max(self._finalized, finalized)
        period = self._head // self._attest_period_blocks
        if period > self._attest_period:
            self._attest_period = period
            keep = range(period - 1, period + 2)
            for device in self._devices.values():
                device.bundles = {p: b for p, b in device.bundles.items() if p in keep}
                device.verdicts = {p: v for p, v in device.verdicts.items() if p in keep}
                device.attempts = {p: n for p, n in device.attempts.items() if p in keep}
                device.pending &= set(keep)
                self._index(device)
            ordered = sorted(self._devices.values(), key=lambda d: (not d.admitted, d.admitted_ms or 0, d.device_pub))
            for device in ordered:
                self._evaluate(device)

    def evict_offline(self) -> None:
        """Forget the offline phones without a lease whose host left more than ``offline_ttl_ms`` ago (each liveness
        tick)."""
        cutoff = self._clock() - self._offline_ttl_ms
        for device in [d for d in self._devices.values() if d.conn_id is None and d.lease_id is None
                       and d.offline_since_ms is not None and d.offline_since_ms <= cutoff]:
            self._remove(device)

    def _replace(self, old: Device | None, new: Device) -> None:
        if old is not None:
            self._remove(old)
        self._devices[new.device_pub] = new

    def _remove(self, device: Device) -> None:
        if self._devices.get(device.device_pub) is device:
            del self._devices[device.device_pub]
        device.verdicts = {}
        self._index(device)

    def _index(self, device: Device) -> None:
        """Keep ``device_id -> device_pubs`` in step with the phone's ok verdicts."""
        ids = frozenset(v.device_id for v in device.verdicts.values() if v.ok and v.device_id is not None)
        for device_id in device.device_ids - ids:
            pubs = self._by_device_id.get(device_id, set())
            pubs.discard(device.device_pub)
            if not pubs:
                self._by_device_id.pop(device_id, None)
        for device_id in ids - device.device_ids:
            self._by_device_id.setdefault(device_id, set()).add(device.device_pub)
        device.device_ids = ids

    def _same_device_id(self, device: Device, device_id: str) -> list[Device]:
        """The other phones whose current verdict carries ``device_id``."""
        others = (self._devices.get(pub) for pub in self._by_device_id.get(device_id, ()))
        return [o for o in others if o is not None and o is not device
                and _device_id(o, self._attest_period) == device_id]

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
        for other in self._same_device_id(device, device_id):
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
        if device.alive_ms is None or device.alive_ms < self._clock() - self._liveness_window_ms:
            reasons.append("no_liveness")
        return reasons

    def _evaluate(self, device: Device) -> None:
        reasons = self._reasons(device)
        admitted = not reasons
        if admitted and not device.admitted:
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
        changed = admitted != device.admitted
        device.admitted = admitted
        device.reasons = tuple(reasons)
        if changed:
            self._settle(device)

    def _settle(self, device: Device) -> None:
        """After ``device`` was admitted or withdrawn: record a first keeper for its ``device_id`` and re-evaluate the
        other phones with that ``device_id`` (a keeper that came back withdraws a clone, a clone may serve while
        the keeper is away). Their running leases are not touched."""
        device_id = _device_id(device, self._attest_period)
        if device_id is None:
            return
        if device.admitted and device_id not in self._keepers:
            assert device.admitted_ms is not None
            self._keepers[device_id] = (device.device_pub, device.admitted_ms)
            self._new_keepers.append((device_id, device.device_pub, device.admitted_ms))
        for other in self._same_device_id(device, device_id):
            self._evaluate(other)


def _device_id(device: Device, attest_period: int) -> str | None:
    verdict = device.best_verdict(attest_period)
    return verdict.device_id if verdict is not None else None


def _major(release: str) -> int:
    try:
        return int(release.split(".")[0])
    except ValueError:
        return 0


def _spec_mismatch(device: Device, verdict: BundleVerdict) -> list[str]:
    """The announced identity fields that differ from the attested device (OTA-variable fields are not compared)."""
    spec, facts = device.announcement.spec, verdict.facts
    pairs = (("manufacturer", spec.manufacturer, facts.manufacturer), ("brand", spec.brand, facts.brand),
             ("model", spec.model, facts.model), ("model_slug", spec.model_slug, facts.model_slug))
    return [f"{RejectReason.MODEL_MISMATCH.value}:{name}" for name, announced, attested in pairs
            if attested is not None and announced != attested]
