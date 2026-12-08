"""The gateway's own proof that idle phones are alive (ARCHITECTURE §7 Admission and Availability).

Admitted time earns availability, so the gateway does not take a host's word that a phone is there: every
``Timing.liveness_interval_s`` it has each owned phone on a welcomed socket sign a fresh nonce over the hub
(``SignNonce`` with ``validator_hotkey`` = the gateway's signing key, so hosts budget it like any other requester:
two per probe interval, within :data:`~spare.protocol.hub.NONCES_PER_PROBE_INTERVAL`), checks the answer against the
phone's identity key and records the proof (:meth:`~spare.gateway.registry.Registry.mark_alive`). The registry admits
a phone only with a proof younger than 2 liveness intervals plus the clock tolerance, and a phone announced again
(after ``DeviceGone`` or a reconnect) needs a new one: it is probed at the next tick, and then once per interval
after its newest proof; an ask that brought no proof is repeated after half an interval. A phone proven within the
interval is not asked, so a leased phone, which its lease's
``LeaseReady`` and receipts prove, is asked only while its lease is starting or ending.

Each tick (at most every second, and four times per interval) also withdraws the phones whose proof aged out and
forgets offline phones past the reconnect TTL. Every probe runs on its own with a bounded wait, so a host that never
answers delays nobody else; the probes in flight are bounded by the registry's phones.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import logging

from ..attestation.bundle import verify_nonce_signature
from ..protocol.common import b64d, new_nonce_hex
from .hub import HostGone, Hub, host_fault
from .registry import Device, Registry
from .util import Clock

log = logging.getLogger(__name__)

LIVENESS_TICK_S = 1.0  # at most; at least four ticks per liveness interval


class Liveness:
    """The supervised liveness loop (:meth:`run`)."""

    def __init__(self, registry: Registry, hub: Hub, clock: Clock, *, requester: str, interval_s: float,
                 wait_s: float) -> None:
        self._registry = registry
        self._hub = hub
        self._clock = clock
        self._requester = requester
        self._interval_ms = int(interval_s * 1000)
        self._tick_s = min(LIVENESS_TICK_S, interval_s / 4)
        # An answer may take at most half an interval, so a lost one leaves room for a second try inside the window.
        self._wait_s = min(wait_s, interval_s / 2)
        self._asked: dict[str, tuple[int | None, int]] = {}  # device_pub -> (conn_id, ms) of its newest probe
        self._probing: dict[str, asyncio.Task[None]] = {}

    async def run(self) -> None:
        try:
            while True:
                self.tick()
                await asyncio.sleep(self._tick_s)
        finally:
            probes = list(self._probing.values())
            for task in probes:
                task.cancel()
            await asyncio.gather(*probes, return_exceptions=True)

    def tick(self) -> None:
        """Withdraw the phones whose proof aged out, forget stale offline phones and probe the phones that are due."""
        self._registry.check_liveness()
        self._registry.evict_offline()
        now = self._clock()
        targets = self._registry.liveness_targets()
        present = {d.device_pub for d in targets}
        for pub in [p for p in self._asked if p not in present and p not in self._probing]:
            del self._asked[pub]
        for device in targets:
            if self._due(device, now):
                pub = device.device_pub
                self._asked[pub] = (device.conn_id, now)
                task = asyncio.create_task(self._probe(device), name=f"liveness:{pub[:8]}")
                self._probing[pub] = task
                task.add_done_callback(functools.partial(self._probed, pub))

    def _probed(self, pub: str, task: asyncio.Task[None]) -> None:
        if self._probing.get(pub) is task:
            del self._probing[pub]

    def _due(self, device: Device, now: int) -> bool:
        if device.device_pub in self._probing or not self._hub.welcomed(device.miner_hotkey):
            return False
        if device.alive_ms is not None and now - device.alive_ms < self._interval_ms:
            return False  # proven recently (a nonce, or its lease's receipts)
        asked = self._asked.get(device.device_pub)
        if asked is None or asked[0] != device.conn_id:
            return True
        # A probe that brought no proof is tried again after half an interval (four asks per probe interval at most,
        # the hosts' budget), so one lost answer never withdraws an honest phone.
        proven = device.alive_ms is not None and device.alive_ms >= asked[1]
        return now - asked[1] >= (self._interval_ms if proven else self._interval_ms // 2)

    async def _probe(self, device: Device) -> None:
        pub, identity = device.device_pub, device.identity_spki_der
        if identity is None:
            return
        nonce = new_nonce_hex()
        with contextlib.suppress(HostGone, TimeoutError):
            answer = await self._hub.request_nonce(pub, nonce, self._requester, self._wait_s)
            if answer.signature is None:
                log.debug("phone did not sign a liveness nonce", extra={"device_pub": pub, "reason": answer.error})
                return
            try:
                signature = b64d(answer.signature)
            except ValueError:
                signature = b""
            if verify_nonce_signature(identity, nonce, self._requester, pub, signature):
                self._registry.mark_alive(pub, self._clock())
            else:
                host_fault(device.miner_hotkey, "bad_liveness_signature", "a liveness nonce signature does not verify",
                           pub)
