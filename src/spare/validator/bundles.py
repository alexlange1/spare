"""Attestation bundle admission (docs/ARCHITECTURE.md §6, D5, D6).

Bundles arrive on the probe link (or, as a fallback, from the gateway relay). Intake is cheap and bounded, before
anything is stored or read from the chain:

* a bundle names its period's anchor block and an attestation period from two before to one after the current one
  (from the cached head, :class:`~spare.validator.chainwatch.CachedBlock`: no input drives more head reads than one
  per :data:`~spare.validator.chainwatch.HEAD_MIN_AGE_S`), and its JSON fits
  :data:`~spare.protocol.hub.MAX_BUNDLE_PUSH_BYTES`;
* its identity chain must prove its ``device_pub`` for its miner hotkey
  (:func:`~spare.attestation.bundle.proves_ownership`, cached and verified off the event loop). A bundle that does
  not can never pass: only that rejection is recorded, with no bundle row and no chain read;
* at most :data:`~spare.protocol.hub.MAX_DEVICES_PER_HOST` ``device_pub`` s per hotkey and period, and
  :data:`MAX_BUNDLES_PER_PERIOD` different bundles per ``(device_pub, period, hotkey)``; once that key has an
  ``ok`` verdict, it stands.

Stored bundles are the work queue, so a restart loses nothing. :meth:`BundleService.verify_pending` verifies every
stored bundle from two periods back to the next one that has no verdict yet:

* the anchor (hash and timestamp) is read from the chain at a **finalized** block (cached); a bundle whose anchor
  is not finalized yet waits;
* the announced :class:`~spare.protocol.devices.DeviceSpec` must match the attested device properties. Specs are
  stored per ``(device_pub, miner_hotkey)`` and only from announcements that prove the ``device_pub``; when one
  changes, that phone's recent ``model_mismatch`` rejections (the only ones a spec decides) are verified again, each
  bundle at most :data:`MAX_BUNDLES_PER_PERIOD` times in all, so flapping specs cannot drive verification;
* the status-list staleness rule blocks only *new* admissions (a device with no earlier ``ok`` verdict); after a
  refresh, bundles refused only for a stale list are verified again.

No input can stop the queue: a bundle that cannot be checked gets a ``bad_chain`` verdict and the loop goes on.
Verdicts are persisted (an ``ok`` one binds its ``device_pub`` to its ``device_id`` for its period, the ``K_id``
binding ``KID_CONFLICT`` reads). After every status-list refresh the stored certificate serials of every ``ok``
verdict the store keeps (the bindings' whole history) are re-checked and newly revoked ones are marked. Stored
bundles older than :data:`BUNDLE_KEEP_PERIODS` periods and announcements not refreshed for ``device_ttl_ms`` are
pruned.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Sequence

from pydantic import ValidationError

from ..attestation.bundle import (
    BundleVerdict,
    IdentityVerdict,
    VerifierConfig,
    proves_ownership,
    verify_bundle,
)
from ..attestation.cache import AnchorCache, IdentityCache, run_verifier
from ..attestation.policy import RULE_REASON, Rule
from ..attestation.status import StatusList, StatusListClient
from ..chain.adapter import ChainAdapter, ChainError
from ..obs import METRICS
from ..protocol.attest import AttestationBundle, anchor_block
from ..protocol.common import b64d
from ..protocol.devices import DeviceAnnouncement, DeviceSpec
from ..protocol.hub import MAX_BUNDLE_PUSH_BYTES, MAX_DEVICES_PER_HOST
from ..protocol.status import RejectReason
from .chainwatch import CachedBlock
from .gateway_client import GatewayClient, GatewayError
from .store import ValidatorStore, VerdictRow

logger = logging.getLogger(__name__)

IDENTITY_CACHE_MAX = 4096
MAX_BUNDLES_PER_PERIOD = 4  # different bundles stored per (device_pub, attest period, hotkey)
BUNDLE_KEEP_PERIODS = 4  # stored bundles of the current and the three previous attestation periods
VERDICTS = METRICS.counter("spare_validator_bundle_verdicts_total", "Bundle verdicts by result.", ("ok",))
REFUSED = METRICS.counter("spare_validator_bundles_refused_total", "Bundles dropped at intake, by reason.",
                          ("reason",))


def now_ms() -> int:
    return int(time.time() * 1000)


class BundleService:
    """Stores, verifies and re-checks attestation bundles."""

    def __init__(self, store: ValidatorStore, chain: ChainAdapter, *, config: VerifierConfig,
                 status: StatusListClient, device_ttl_ms: int | None = None) -> None:
        self._store = store
        self._chain = chain
        self._config = config
        self._status = status
        self._device_ttl_ms = device_ttl_ms
        self._identities = IdentityCache(IDENTITY_CACHE_MAX)
        self._anchors = AnchorCache(chain)
        self._head = CachedBlock(chain.current_block)
        self._finalized = CachedBlock(chain.finalized_block)
        self._pruned_period = -1
        self._wake = asyncio.Event()
        self._verify_lock = asyncio.Lock()
        self.verdicts_stored = 0  # verdicts persisted by this process (the device-set resolver's cue)

    @property
    def attest_period_blocks(self) -> int:
        return self._config.attest_period_blocks

    @property
    def identity_cache_size(self) -> int:
        return len(self._identities)

    # ------------------------------------------------------------------ intake

    async def announce(self, miner_hotkey: str, announcement: DeviceAnnouncement) -> bool:
        """Store the spec of an announcement that proves its ``device_pub`` for ``miner_hotkey``. Returns whether
        it does: only such an announcement may claim the ``device_pub`` on the probe link."""
        identity = await self._identity(announcement.identity_chain, miner_hotkey)
        pub = announcement.device_pub
        if not proves_ownership(identity, pub):
            return False
        spec_json = announcement.spec.model_dump_json()
        previous = await self._store.put_device(pub, miner_hotkey, spec_json, announcement.host.model_dump_json(),
                                                now_ms())
        if previous is not None and previous != spec_json:  # verdicts against the old spec are checked again
            if await self._store.forget_rejections(pub, miner_hotkey, await self._current_period() - 1,
                                                   reason=RejectReason.MODEL_MISMATCH.value,
                                                   max_attempts=MAX_BUNDLES_PER_PERIOD):
                self._wake.set()
        return True

    async def gone(self, miner_hotkey: str, device_pub: str) -> None:
        await self._store.mark_device_gone(device_pub, miner_hotkey)

    async def submit(self, bundle: AttestationBundle, announcement: DeviceAnnouncement | None, source: str) -> None:
        """Take a received bundle (cheap and bounded, see the module docstring; verification runs in
        :meth:`verify_pending`)."""
        raw = bundle.model_dump_json()
        refusal = await self._intake_refusal(bundle, raw)
        if refusal is not None:
            self._refuse(bundle, refusal)
            return
        if announcement is not None:
            await self.announce(bundle.miner_hotkey, announcement)
        key = (bundle.device_pub, bundle.attest_period, bundle.miner_hotkey)
        previous = await self._store.bundle_json(*key)
        if previous == raw:
            return
        identity = await self._identity(bundle.identity_chain, bundle.miner_hotkey)
        if not proves_ownership(identity, bundle.device_pub):
            await self._reject_unproven(bundle, identity)
            return
        if previous is None:
            if await self._hotkey_full(bundle):
                return
            await self._store.put_bundle(*key, raw, source, now_ms())
            await self._store.delete_verdict(*key)  # the rejection of an earlier, unproven bundle of this key
        else:  # a different bundle for the same period may fix a rejected one; an ok verdict stands
            if await self._store.has_verdict(*key, ok=True):
                return
            if not await self._store.replace_bundle(*key, raw, source, max_attempts=MAX_BUNDLES_PER_PERIOD):
                self._refuse(bundle, "too_many_bundles")
                return
            await self._store.delete_verdict(*key)
        self._wake.set()

    async def _intake_refusal(self, bundle: AttestationBundle, raw: str) -> str | None:
        """Why the bundle is dropped before anything else, or None."""
        if len(raw) > MAX_BUNDLE_PUSH_BYTES:
            return "too_large"
        if bundle.anchor_block != anchor_block(bundle.attest_period, self._config.attest_period_blocks):
            return "anchor"
        current = await self._current_period()
        if bundle.attest_period == current + 2:  # the cached head may lag a period boundary: look again (bounded)
            current = await self._current_period(fresh=True)
        if not current - 2 <= bundle.attest_period <= current + 1:
            return "period"
        return None

    async def _hotkey_full(self, bundle: AttestationBundle) -> bool:
        """True (and the bundle refused) if its hotkey already pushed bundles for MAX_DEVICES_PER_HOST phones in
        that period."""
        pushed = await self._store.pushed_device_pubs(bundle.miner_hotkey, bundle.attest_period)
        if len(pushed) < MAX_DEVICES_PER_HOST:
            return False
        self._refuse(bundle, "too_many_devices")
        return True

    @staticmethod
    def _refuse(bundle: AttestationBundle, reason: str) -> None:
        REFUSED.inc(reason=reason)
        logger.info("bundle refused at intake: %s", reason, extra={
            "event": "bundle_refused", "device_pub": bundle.device_pub, "miner_hotkey": bundle.miner_hotkey,
            "period": bundle.attest_period, "reason": reason})

    async def _reject_unproven(self, bundle: AttestationBundle, identity: IdentityVerdict) -> None:
        """Record why a bundle whose identity does not prove its ``device_pub`` is refused (once per key)."""
        key = (bundle.device_pub, bundle.attest_period, bundle.miner_hotkey)
        if await self._store.has_verdict(*key):
            return
        if await self._hotkey_full(bundle):
            return
        reasons = identity.reasons if not identity.ok else (RULE_REASON[Rule.BUNDLE_SIG],)
        await self._persist_row(_rejection(*key, reasons))

    async def fetch_relay(self, gateway: GatewayClient) -> int:
        """Pull bundles from the gateway relay (fallback path). Returns how many were submitted."""
        try:
            bundles = await gateway.relay_bundles()
        except GatewayError as exc:
            logger.info("relay bundle fetch failed: %s", exc, extra={"event": "relay_bundles_failed"})
            return 0
        for bundle in bundles:
            await self.submit(bundle, None, "relay")
        return len(bundles)

    # ------------------------------------------------------------------ verification

    async def current_attest_period(self) -> int:
        return await self._current_period(fresh=True)

    async def _current_period(self, *, fresh: bool = False) -> int:
        """The attestation period of the cached chain head (:class:`~spare.validator.chainwatch.CachedBlock`)."""
        return await self._head.get(fresh=fresh) // self._config.attest_period_blocks

    async def verify_pending(self) -> int:
        """Verify every stored bundle without a verdict, from two periods back (late bundles get STALE_BUNDLE) to
        the next one. Returns the count."""
        async with self._verify_lock:
            self._wake.clear()
            current = await self._current_period(fresh=True)
            finalized = await self._finalized.get(fresh=True)
            status_list = await self._status_list()
            if status_list is None:
                logger.warning("no attestation status list yet: bundle verification waits",
                               extra={"event": "status_list_missing"})
                return 0
            done = 0
            for device_pub, period, hotkey in await self._store.unverified_bundles(current - 2, current + 1):
                raw = await self._store.bundle_json(device_pub, period, hotkey)
                if raw is None:
                    continue
                try:
                    bundle = AttestationBundle.model_validate_json(raw)
                except ValidationError:
                    logger.error("stored bundle no longer parses", extra={"device_pub": device_pub})
                    await self._persist_row(_rejection(device_pub, period, hotkey, (RejectReason.BAD_CHAIN,)))
                    continue
                if bundle.anchor_block > finalized:
                    continue
                try:
                    verdict = await self._verify(bundle, current, status_list)
                except ChainError as exc:
                    logger.warning("anchor read failed, bundle waits: %s", exc, extra={"device_pub": device_pub,
                                                                                     "miner_hotkey": hotkey})
                    continue
                except Exception:  # one bundle never stops the queue: it is rejected
                    logger.exception("bundle verification failed", extra={"device_pub": device_pub,
                                                                           "miner_hotkey": hotkey})
                    await self._persist_row(_rejection(device_pub, period, hotkey, (RejectReason.BAD_CHAIN,)))
                    continue
                await self._persist(verdict)
                done += 1
            await self._prune(current)
            return done

    async def _status_list(self) -> StatusList | None:
        return self._status.current or await self._status.refresh()

    async def _identity(self, chain_b64: Sequence[str], miner_hotkey: str) -> IdentityVerdict:
        return await self._identities.verdict([b64d(cert) for cert in chain_b64], miner_hotkey=miner_hotkey,
                                              config=self._config)

    async def _verify(self, bundle: AttestationBundle, current: int, status_list: StatusList) -> BundleVerdict:
        anchor = await self._anchors.anchor(bundle.anchor_block, final=True)
        spec_json = await self._store.device_spec_json(bundle.device_pub, bundle.miner_hotkey)
        spec = DeviceSpec.model_validate_json(spec_json) if spec_json else None
        new_admission = not await self._store.has_ok_verdict(bundle.device_pub, bundle.miner_hotkey)
        identity = await self._identity(bundle.identity_chain, bundle.miner_hotkey)
        return await run_verifier(  # the verifier's own threads: a flood of bundles never starves other thread work
            verify_bundle, bundle, config=self._config, anchor=anchor, current_attest_period=current,
            status_list=status_list, identity=identity, announced_spec=spec, new_admission=new_admission)

    async def _persist(self, verdict: BundleVerdict) -> None:
        facts = verdict.facts
        await self._persist_row(VerdictRow(
            device_pub=verdict.device_pub, attest_period=verdict.attest_period, miner_hotkey=verdict.miner_hotkey,
            ok=verdict.ok, reasons=tuple(r.value for r in verdict.reasons),
            shadow_reasons=tuple(r.value for r in verdict.shadow_reasons), device_id=verdict.device_id,
            identity_spki=verdict.identity_spki_der, model=facts.model, model_slug=facts.model_slug,
            android_release=facts.android_release, cert_serials=verdict.cert_serials, revoked=False,
            factory_batches=verdict.factory_batches))

    async def _persist_row(self, row: VerdictRow) -> None:
        await self._store.put_verdict(row, now_ms())
        self.verdicts_stored += 1
        VERDICTS.inc(ok=str(row.ok).lower())
        logger.info("bundle verdict", extra={"event": "bundle_verdict", "device_pub": row.device_pub,
                                             "miner_hotkey": row.miner_hotkey, "period": row.attest_period,
                                             "reason": ",".join(row.reasons) or "ok"})

    async def _prune(self, current: int) -> None:
        """Once per attestation period: drop old stored bundles and announcements nobody refreshed."""
        if current <= self._pruned_period:
            return
        self._pruned_period = current
        await self._store.prune_bundles(current - BUNDLE_KEEP_PERIODS + 1)
        if self._device_ttl_ms is not None:
            await self._store.prune_devices(now_ms() - self._device_ttl_ms)

    # ------------------------------------------------------------------ revocation

    async def refresh_status_list(self) -> int:
        """Refresh the status list and re-check every stored ``ok`` verdict, the whole device history: an old verdict
        is a ``K_id`` binding for as long as it is kept, so a revoked keybox's bindings stop counting at once, not
        only its newest ones. Returns how many were newly revoked. A fresh list also re-verifies the bundles refused
        only because the list was stale."""
        status_list = await self._status.refresh()
        if status_list is None:
            return 0
        current = await self.current_attest_period()
        if not status_list.is_stale(self._config.status_list_max_age) and await self._store.forget_rejections_for(
                (RejectReason.STATUS_LIST_STALE.value,), current - 1):
            self._wake.set()
        revoked = 0
        for row in await self._store.verdicts():
            if row.ok and not row.revoked and status_list.revoked_among(row.cert_serials):
                await self._store.mark_revoked(row.device_pub, row.attest_period, row.miner_hotkey)
                revoked += 1
                logger.warning("device revoked by the status list", extra={
                    "event": "device_revoked", "device_pub": row.device_pub, "miner_hotkey": row.miner_hotkey})
        return revoked

    # ------------------------------------------------------------------ loop

    async def run(self, stop: asyncio.Event, *, interval_s: float) -> None:
        """Verify whenever bundles arrive (and every ``interval_s`` for deferred anchors) until ``stop``."""
        while not stop.is_set():
            try:
                await self.verify_pending()
            except ChainError as exc:
                logger.warning("bundle verification paused: %s", exc, extra={"event": "bundles_paused"})
            except Exception:  # never let one bad pass end the validator
                logger.exception("bundle verification pass failed", extra={"event": "bundles_failed"})
            waiter = asyncio.ensure_future(self._wake.wait())
            stopper = asyncio.ensure_future(stop.wait())
            try:
                await asyncio.wait({waiter, stopper}, timeout=interval_s, return_when=asyncio.FIRST_COMPLETED)
            finally:
                waiter.cancel()
                stopper.cancel()


def _rejection(device_pub: str, attest_period: int, miner_hotkey: str,
               reasons: Sequence[RejectReason]) -> VerdictRow:
    """A rejection recorded without a full verification (an unproven identity, a bundle that cannot be read)."""
    return VerdictRow(device_pub=device_pub, attest_period=attest_period, miner_hotkey=miner_hotkey, ok=False,
                      reasons=tuple(r.value for r in reasons), shadow_reasons=(), device_id=None, identity_spki=None,
                      model=None, model_slug=None, android_release=None, cert_serials=(), revoked=False)
