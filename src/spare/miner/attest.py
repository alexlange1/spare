"""Attestation periods on the host (docs/ARCHITECTURE.md D5, D6, §8).

Each attestation period ``P`` (``block // attest_period_blocks``) the host:

1. waits until the anchor block :func:`~spare.protocol.attest.anchor_block` (``P * attest_period_blocks``, block 1
   for period 0) is finalized and reads its hash,
2. asks every ready phone for ``serial_attestation(anchor_hash, miner_hotkey)`` (the phone creates ``K_ser``
   bound to the anchor, the hotkey and its own ``K_id``, and signs the bundle preimage with ``K_id``),
3. pushes each :class:`~spare.protocol.attest.AttestationBundle` on every link (hub and probe links),
4. commits ``sd1|P|<count>|<root>`` with the miner hotkey, the RFC 6962 root over the sorted ``device_pub`` hex
   strings of the phones that produced a bundle (once per period, remembered across restarts). A refused
   commitment is retried with backoff until the period ends (a pool refusal such as ``Priority is too low`` when
   another transaction of the hotkey races it is transient); only a refusal in :data:`PERMANENT_COMMIT_ERRORS`
   gives the period up.

Phones that join or come back during a period are attested for it on the spot; phones whose attestation failed
are retried every ``retry_s`` until the period ends, also while a refused commitment waits for its next attempt.
Every attempt commits the phones attested so far, never an older set: validators reproduce the root from the bundles
they hold when the commitment lands, and those include every bundle pushed meanwhile. A period that fails for any
reason (chain unavailable, a full disk) is retried with backoff, so attestation never stops for the life of the
host; :attr:`Attestor.completed_period` tells readiness how far it got.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable

from ..chain import ChainError, normalize_block_hash
from ..chain.adapter import ChainAdapter
from ..chain.keys import KeyBundle
from ..crypto.merkle import sorted_ascii_root
from ..phones.agent_client import AgentClientError
from ..phones.transport import PhoneError
from ..protocol.attest import AttestationBundle, anchor_block, device_set_payload
from ..protocol.common import b64e
from .fleet import Fleet, ManagedPhone, PhoneEvent, PhoneEventKind
from .link import Backoff, TaskSet
from .metrics import MinerMetrics
from .store import MinerStore

log = logging.getLogger(__name__)

BundlePublisher = Callable[[AttestationBundle], Awaitable[None]]
#: Commitment refusals that retrying within the period cannot fix.
PERMANENT_COMMIT_ERRORS = frozenset({"HotKeyNotRegisteredInSubNet"})


class Attestor:
    """Builds the host's attestation bundles and device-set commitments, period by period."""

    def __init__(self, chain: ChainAdapter, fleet: Fleet, store: MinerStore, *, signer: KeyBundle, netuid: int,
                 attest_period_blocks: int, publish: BundlePublisher, retry_s: float = 5.0,
                 attest_timeout_s: float = 60.0, metrics: MinerMetrics | None = None) -> None:
        if attest_period_blocks < 1:
            raise ValueError("attest_period_blocks must be >= 1")
        self._chain = chain
        self._fleet = fleet
        self._store = store
        self._signer = signer
        self._hotkey = signer.hotkey_ss58
        self._netuid = netuid
        self._apb = attest_period_blocks
        self._publish = publish
        self._retry_s = retry_s
        self._attest_timeout_s = attest_timeout_s
        self._metrics = metrics or MinerMetrics()
        self._period: int | None = None
        self._completed: int | None = None
        self._anchor_hash: str | None = None
        self._bundles: dict[str, AttestationBundle] = {}
        self._in_flight: set[str] = set()
        self._tasks = TaskSet("attest")
        self._period_done = asyncio.Event()
        self._period_cond = asyncio.Condition()
        fleet.add_listener(self._on_phone_event)

    # ------------------------------------------------------------------ views

    @property
    def period(self) -> int | None:
        """The attestation period of the current bundles (None before the first anchor was read)."""
        return self._period

    @property
    def completed_period(self) -> int | None:
        """The latest period whose bundles and commitment attempt completed (None before the first)."""
        return self._completed

    def bundles(self) -> list[AttestationBundle]:
        """Current bundles (the latest period each phone was attested for), sorted by device_pub."""
        return [self._bundles[pub] for pub in sorted(self._bundles)]

    def bundle_for(self, device_pub: str) -> AttestationBundle | None:
        return self._bundles.get(device_pub)

    async def wait_period(self, period: int, timeout_s: float) -> None:
        """Wait until bundles (and the commit attempt) for ``period`` or later are done (tests, readiness)."""
        async with asyncio.timeout(timeout_s), self._period_cond:
            await self._period_cond.wait_for(
                lambda: self._period is not None and self._period >= period and self._period_done.is_set())

    # ------------------------------------------------------------------ loop

    async def run(self) -> None:
        """Attest every period until cancelled; a failing period is retried with backoff."""
        backoff = Backoff(base_s=0.5, cap_s=30.0)
        try:
            while True:
                try:
                    period = await self._chain.current_block() // self._apb
                    await self.run_period(period)
                    backoff.reset()
                    await self._wait_next_period(period)
                except ChainError as exc:
                    delay = backoff.next_delay()
                    log.warning("chain unavailable for attestation (%s), retry in %.1f s", type(exc).__name__,
                                delay, extra={"event": "attest_chain_error"})
                    await asyncio.sleep(delay)
                except Exception:  # a store or phone defect must not end attestation for the life of the host
                    delay = backoff.next_delay()
                    log.exception("attestation failed, retry in %.1f s", delay, extra={"event": "attest_error"})
                    await asyncio.sleep(delay)
        finally:
            await self._tasks.cancel_all()

    async def run_period(self, period: int) -> list[AttestationBundle]:
        """Anchor, attest every ready phone and commit the device set for ``period``."""
        anchor = anchor_block(period, self._apb)
        await self._wait_finalized(anchor)
        anchor_hash = normalize_block_hash(await self._chain.block_hash(anchor))
        self._period_done.clear()
        if self._period != period:
            self._period, self._anchor_hash = period, anchor_hash
            self._metrics.attest_period.set(period)
            log.info("attestation period %d anchored at block %d", period, anchor,
                     extra={"event": "attest_period", "period": period})
        phones = [p for p in self._fleet.ready() if not self._has_bundle(p, period)]
        await asyncio.gather(*(self.attest_phone(p) for p in phones))
        await self._commit_device_set(period)
        self._completed = period
        self._period_done.set()
        async with self._period_cond:
            self._period_cond.notify_all()
        return self._built(period)

    def _built(self, period: int) -> list[AttestationBundle]:
        """The bundles built so far for ``period``."""
        return [b for b in self._bundles.values() if b.attest_period == period]

    async def _wait_finalized(self, block: int) -> None:
        delay = max(0.05, min(2.0, await self._chain.block_time_s()))
        while await self._chain.finalized_block() < block:  # noqa: ASYNC110 - polling the chain, no event exists
            await asyncio.sleep(delay)

    async def _wait_next_period(self, period: int) -> None:
        """Wait for the next anchor, retrying phones that still lack a bundle for ``period`` meanwhile."""
        next_anchor = anchor_block(period + 1, self._apb)
        while True:
            try:
                await self._chain.wait_for_block(next_anchor, timeout_s=self._retry_s)
                return
            except TimeoutError:
                await self._attest_missing(period)

    async def _retry_missing(self, period: int, delay_s: float) -> None:
        """Wait ``delay_s`` (a refused commitment's backoff), retrying phones that still lack a bundle for ``period``
        every ``retry_s`` meanwhile, so a commitment that keeps failing never holds back a phone's bundle."""
        loop = asyncio.get_running_loop()
        until = loop.time() + delay_s
        while (left := until - loop.time()) > 0:
            await asyncio.sleep(min(left, self._retry_s))
            await self._attest_missing(period)

    async def _attest_missing(self, period: int) -> None:
        missing = [p for p in self._fleet.ready() if not self._has_bundle(p, period)]
        if missing:
            await asyncio.gather(*(self.attest_phone(p) for p in missing))

    def _has_bundle(self, phone: ManagedPhone, period: int) -> bool:
        bundle = self._bundles.get(phone.device_pub or "")
        return bundle is not None and bundle.attest_period == period

    # ------------------------------------------------------------------ per phone

    async def attest_phone(self, phone: ManagedPhone) -> AttestationBundle | None:
        """Build and publish this phone's bundle for the current period (None if not possible right now)."""
        period, anchor_hash = self._period, self._anchor_hash
        pub = phone.device_pub
        if period is None or anchor_hash is None or pub is None or not phone.online or pub in self._in_flight:
            return None
        self._in_flight.add(pub)
        try:
            async with asyncio.timeout(self._attest_timeout_s):
                proof = await phone.transport.serial_attestation(anchor_hash, self._hotkey)
            bundle = AttestationBundle(
                miner_hotkey=self._hotkey, device_pub=pub, attest_period=period,
                anchor_block=anchor_block(period, self._apb),
                anchor_block_hash=anchor_hash, identity_chain=[b64e(c) for c in phone.identity_chain],
                serial_chain=[b64e(c) for c in proof.serial_chain], identity_sig=b64e(proof.identity_sig),
                host=self._fleet.host_info, created_ms=time.time_ns() // 1_000_000,
            )
        except (PhoneError, AgentClientError, OSError, TimeoutError, ValueError) as exc:
            self._metrics.bundles.inc(ok="false")
            log.warning("%s attestation failed: %s", phone.label, type(exc).__name__,
                        extra={"event": "bundle_failed", "device_pub": pub, "period": period})
            return None
        finally:
            self._in_flight.discard(pub)
        if self._period != period:  # a newer period started meanwhile
            return None
        self._bundles[pub] = bundle
        self._metrics.bundles.inc(ok="true")
        log.info("%s attested", phone.label, extra={"event": "bundle_built", "device_pub": pub, "period": period})
        try:
            await self._publish(bundle)
        except Exception:
            log.exception("publishing a bundle failed", extra={"event": "bundle_publish_error", "device_pub": pub})
        return bundle

    async def _on_phone_event(self, event: PhoneEvent) -> None:
        if event.kind in (PhoneEventKind.ENROLLED, PhoneEventKind.BACK, PhoneEventKind.REBOOTED):
            phone = event.phone
            if self._period is not None and not self._has_bundle(phone, self._period):
                self._tasks.spawn(self.attest_phone(phone), name=f"attest-{phone.label}")

    # ------------------------------------------------------------------ device-set commitment

    async def _commit_device_set(self, period: int) -> None:
        """Commit the phones attested for ``period``, once. Every attempt names the bundles built so far (phones are
        retried between attempts): a set without a bundle validators already hold would not reproduce there."""
        if not self._built(period):
            log.info("no attested phones, no device-set commitment", extra={"event": "device_set_empty",
                                                                             "period": period})
            return
        if await self._store.commit_for(period) is not None:
            return
        unavailable = Backoff(base_s=0.5, cap_s=10.0)
        refused = Backoff(base_s=1.0, cap_s=300.0)  # a refused extrinsic may cost a fee: retry more slowly
        end_block = (period + 1) * self._apb
        while True:
            device_pubs = [b.device_pub for b in self._built(period)]
            payload = device_set_payload(period, len(device_pubs), sorted_ascii_root(device_pubs))
            try:
                result = await self._chain.commit(self._netuid, payload, self._signer)
            except ChainError as exc:
                if await self._period_over(end_block):
                    self._metrics.commits.inc(ok="false")
                    log.error("device-set commitment missed period %d", period, extra={"event": "device_set_missed",
                                                                                      "period": period})
                    return
                delay = unavailable.next_delay()
                log.warning("device-set commit failed (%s), retry in %.1f s", type(exc).__name__, delay)
                await self._retry_missing(period, delay)
                continue
            if not result.success:
                if result.message in PERMANENT_COMMIT_ERRORS or await self._period_over(end_block):
                    self._metrics.commits.inc(ok="false")
                    log.error("device-set commitment rejected: %s", result.message,
                              extra={"event": "device_set_rejected", "period": period, "reason": result.message})
                    return
                delay = refused.next_delay()
                log.warning("device-set commitment refused (%s), retry in %.1f s", result.message, delay,
                            extra={"event": "device_set_refused", "period": period, "reason": result.message})
                await self._retry_missing(period, delay)
                continue
            await self._store.record_commit(period, payload, result.block)
            self._metrics.commits.inc(ok="true")
            log.info("device-set committed: %d phones", len(device_pubs),
                     extra={"event": "device_set_committed", "period": period, "block": result.block})
            return

    async def _period_over(self, end_block: int) -> bool:
        try:
            return await self._chain.current_block() >= end_block
        except ChainError:
            return False
