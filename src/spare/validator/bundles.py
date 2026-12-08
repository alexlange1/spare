"""Attestation bundle admission (docs/ARCHITECTURE.md §6, D5, D6).

Bundles arrive on the probe link (or, as a fallback, from the gateway relay) and are stored raw first, so the
``bundles`` table is the work queue and a restart loses nothing. :meth:`BundleService.verify_pending` verifies
every stored bundle of the current and previous attestation period that has no verdict yet:

* the anchor (hash and timestamp) is read from the chain at a **finalized** block; a bundle whose anchor is
  not finalized yet waits;
* identity-chain verdicts are cached by ``(chain fingerprint, miner hotkey)``: they do not depend on time;
* the announced :class:`~spare.protocol.devices.DeviceSpec` must match the attested device properties;
* the status-list staleness rule blocks only *new* admissions (a device with no earlier ``ok`` verdict).

Verdicts and ``(device_pub, device_id)`` bindings are persisted. After every status-list refresh the stored
certificate serials of recent ``ok`` verdicts are re-checked and newly revoked devices are marked.
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC, datetime

from pydantic import ValidationError

from ..attestation.bundle import (
    AnchorBlock,
    BundleVerdict,
    IdentityVerdict,
    VerifierConfig,
    verify_bundle,
    verify_identity_chain,
)
from ..attestation.chain import chain_fingerprint
from ..attestation.status import StatusList, StatusListClient
from ..chain.adapter import ChainAdapter, ChainError
from ..obs import METRICS
from ..protocol.attest import AttestationBundle
from ..protocol.common import b64d
from ..protocol.devices import DeviceAnnouncement, DeviceSpec
from .gateway_client import GatewayClient, GatewayError
from .store import ValidatorStore, VerdictRow

logger = logging.getLogger(__name__)

IDENTITY_CACHE_MAX = 4096
VERDICTS = METRICS.counter("spare_validator_bundle_verdicts_total", "Bundle verdicts by result.", ("ok",))


def now_ms() -> int:
    return int(time.time() * 1000)


class BundleService:
    """Stores, verifies and re-checks attestation bundles."""

    def __init__(self, store: ValidatorStore, chain: ChainAdapter, *, config: VerifierConfig,
                 status: StatusListClient) -> None:
        self._store = store
        self._chain = chain
        self._config = config
        self._status = status
        self._identity_cache: dict[tuple[str, str], IdentityVerdict] = {}
        self._wake = asyncio.Event()
        self._verify_lock = asyncio.Lock()

    @property
    def attest_period_blocks(self) -> int:
        return self._config.attest_period_blocks

    @property
    def identity_cache_size(self) -> int:
        return len(self._identity_cache)

    # ------------------------------------------------------------------ intake

    async def announce(self, miner_hotkey: str, announcement: DeviceAnnouncement) -> None:
        """Remember a device announcement (its spec is checked against the attestation)."""
        await self._store.put_device(announcement.device_pub, miner_hotkey, announcement.spec.model_dump_json(),
                                     announcement.host.model_dump_json(), now_ms())

    async def gone(self, miner_hotkey: str, device_pub: str) -> None:
        await self._store.mark_device_gone(device_pub, miner_hotkey)

    async def submit(self, bundle: AttestationBundle, announcement: DeviceAnnouncement | None, source: str) -> None:
        """Store a received bundle for verification (cheap; verification runs in :meth:`verify_pending`)."""
        if announcement is not None:
            await self.announce(bundle.miner_hotkey, announcement)
        raw = bundle.model_dump_json()
        stored = await self._store.put_bundle(bundle.device_pub, bundle.attest_period, bundle.miner_hotkey, raw,
                                              source, now_ms())
        if not stored:
            previous = await self._store.bundle_json(bundle.device_pub, bundle.attest_period, bundle.miner_hotkey)
            if previous == raw or await self._store.has_ok_verdict(bundle.device_pub, bundle.miner_hotkey):
                return
            # A different bundle for the same period may fix an earlier rejected one: verify it again.
            await self._store.replace_bundle(bundle.device_pub, bundle.attest_period, bundle.miner_hotkey, raw,
                                             source, now_ms())
            await self._forget_rejection(bundle)
        self._wake.set()

    async def _forget_rejection(self, bundle: AttestationBundle) -> None:
        rows = await self._store.verdicts(min_period=bundle.attest_period, max_period=bundle.attest_period)
        for row in rows:
            if row.device_pub == bundle.device_pub and row.miner_hotkey == bundle.miner_hotkey and not row.ok:
                await self._store.delete_verdict(row.device_pub, row.attest_period, row.miner_hotkey)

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
        return await self._chain.current_block() // self._config.attest_period_blocks

    async def verify_pending(self) -> int:
        """Verify every stored bundle of the last three periods without a verdict (only the current and previous
        period can pass). Returns the count."""
        async with self._verify_lock:
            self._wake.clear()
            current = await self.current_attest_period()
            finalized = await self._chain.finalized_block()
            status_list = await self._status_list()
            if status_list is None:
                logger.warning("no attestation status list yet: bundle verification waits",
                               extra={"event": "status_list_missing"})
                return 0
            done = 0
            # one period further back than admission allows, so late bundles get a STALE_BUNDLE verdict
            for device_pub, _period, hotkey, raw in await self._store.unverified_bundles(max(0, current - 2)):
                try:
                    bundle = AttestationBundle.model_validate_json(raw)
                except ValidationError:
                    logger.error("stored bundle no longer parses", extra={"device_pub": device_pub})
                    continue
                if bundle.anchor_block > finalized:
                    continue
                try:
                    verdict = await self._verify(bundle, current, status_list)
                except ChainError as exc:
                    logger.warning("anchor read failed, bundle waits: %s", exc, extra={"device_pub": device_pub,
                                                                                     "miner_hotkey": hotkey})
                    continue
                await self._persist(verdict)
                done += 1
            return done

    async def _status_list(self) -> StatusList | None:
        return self._status.current or await self._status.refresh()

    async def _anchor(self, block: int) -> AnchorBlock:
        block_hash = await self._chain.block_hash(block)
        ts_ms = await self._chain.block_timestamp_ms(block)
        return AnchorBlock(number=block, block_hash=block_hash, timestamp=datetime.fromtimestamp(ts_ms / 1000, tz=UTC))

    def _identity(self, bundle: AttestationBundle) -> IdentityVerdict:
        chain_der = [b64d(cert) for cert in bundle.identity_chain]
        key = (chain_fingerprint(chain_der), bundle.miner_hotkey)
        cached = self._identity_cache.get(key)
        if cached is None:
            cached = verify_identity_chain(chain_der, miner_hotkey=bundle.miner_hotkey, config=self._config)
            if len(self._identity_cache) >= IDENTITY_CACHE_MAX:
                self._identity_cache.pop(next(iter(self._identity_cache)))
            self._identity_cache[key] = cached
        return cached

    async def _verify(self, bundle: AttestationBundle, current: int, status_list: StatusList) -> BundleVerdict:
        anchor = await self._anchor(bundle.anchor_block)
        spec_json = await self._store.device_spec_json(bundle.device_pub)
        spec = DeviceSpec.model_validate_json(spec_json) if spec_json else None
        new_admission = not await self._store.has_ok_verdict(bundle.device_pub, bundle.miner_hotkey)

        def run() -> BundleVerdict:
            return verify_bundle(bundle, config=self._config, anchor=anchor, current_attest_period=current,
                                 status_list=status_list, identity=self._identity(bundle), announced_spec=spec,
                                 new_admission=new_admission)

        return await asyncio.to_thread(run)

    async def _persist(self, verdict: BundleVerdict) -> None:
        facts = verdict.facts
        row = VerdictRow(
            device_pub=verdict.device_pub, attest_period=verdict.attest_period, miner_hotkey=verdict.miner_hotkey,
            ok=verdict.ok, reasons=tuple(r.value for r in verdict.reasons),
            shadow_reasons=tuple(r.value for r in verdict.shadow_reasons), device_id=verdict.device_id,
            identity_spki=verdict.identity_spki_der, model=facts.model, model_slug=facts.model_slug,
            android_release=facts.android_release, cert_serials=verdict.cert_serials, revoked=False)
        stamp = now_ms()
        await self._store.put_verdict(row, stamp)
        if verdict.ok and verdict.device_id is not None:
            await self._store.put_kid_binding(verdict.device_pub, verdict.device_id, stamp)
        VERDICTS.inc(ok=str(verdict.ok).lower())
        logger.info("bundle verdict", extra={"event": "bundle_verdict", "device_pub": verdict.device_pub,
                                             "miner_hotkey": verdict.miner_hotkey, "period": verdict.attest_period,
                                             "reason": ",".join(r.value for r in verdict.reasons) or "ok"})

    # ------------------------------------------------------------------ revocation

    async def refresh_status_list(self) -> int:
        """Refresh the status list and re-check stored ``ok`` verdicts. Returns how many were newly revoked."""
        status_list = await self._status.refresh()
        if status_list is None:
            return 0
        current = await self.current_attest_period()
        revoked = 0
        for row in await self._store.verdicts(min_period=max(0, current - 2)):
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
            waiter = asyncio.ensure_future(self._wake.wait())
            stopper = asyncio.ensure_future(stop.wait())
            try:
                await asyncio.wait({waiter, stopper}, timeout=interval_s, return_when=asyncio.FIRST_COMPLETED)
            finally:
                waiter.cancel()
                stopper.cancel()
