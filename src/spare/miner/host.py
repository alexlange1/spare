"""The miner host: phones, attestation, leases, hub and probe links, status and public endpoints in one object.

:class:`MinerHost` wires the parts together and owns their lifecycle; :mod:`spare.miner.main` builds one from
:class:`~spare.config.Settings` and runs it until SIGTERM. Tests build it directly with a
:class:`~spare.chain.fake.FakeChain` and simulated phones.

Startup order: refuse a chain that is not the configured network's
(:func:`~spare.config.check_chain_matches_network`), open the store, enroll the phones (an adb phone only with the
identity pinned in the store when it first enrolled, unless ``reenroll`` names it), resume persisted leases,
then start the health loop, the attestation loop, the hub link and the probe links (each restarted after a crash,
:meth:`~spare.miner.link.TaskSet.spawn_supervised`) and the HTTP servers. Shutdown cancels the loops in reverse
order; running sessions stay open on the phones and in the store, so a restarted host resumes them.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import SecretStr

from ..chain import ChainError
from ..chain.adapter import ChainAdapter
from ..chain.keys import KeyBundle
from ..config import Network, Timing, check_chain_matches_network
from ..net.btauth import NonceStore
from ..phones.transport import PhoneTransport
from ..protocol.attest import AttestationBundle
from ..protocol.common import WireModel
from ..protocol.devices import HostInfo
from ..protocol.hub import BundlePush, DeviceGone, DeviceUpdate
from .asgi import AsgiServer
from .attest import Attestor
from .clock import GatewayClock, wall_ms
from .fleet import Fleet, PhoneEvent, PhoneEventKind, PhoneState
from .hub_client import HubClient
from .link import Backoff, LinkState, TaskSet
from .metrics import MinerMetrics
from .probe_client import ProbeManager
from .public_api import PermitCache, advertised_endpoint, create_public_app
from .sessions import SessionManager
from .status import create_status_app
from .store import MinerStore

log = logging.getLogger(__name__)

HOST_VERSION = "spare-miner/0.1.0"
STORE_FILE = "miner.sqlite3"
START_MARGIN_S = 2.0  # a phone gets this much less time to start a session than the gateway waits for it


@dataclass(frozen=True)
class HostOptions:
    """Everything the host needs besides the chain and the phones."""

    signer: KeyBundle  # miner hotkey (signs btauth and the sd1 commitments)
    network: Network  # the chain must be this network's (checked against its genesis at start)
    netuid: int
    timing: Timing
    gateway_url: str
    host: HostInfo
    state_dir: Path
    gateway_hotkey: str | None = None  # None: read it from the gateway's GET /v1/trust
    plaintext_bundles: bool = True  # bundles (serial chains) also on ws:// links and the public HTTP endpoint
    status_listen: str | None = None
    metrics_token: SecretStr | None = None  # GET /metrics of the status app
    public_listen: str | None = None
    public_url: str | None = None
    static_validators: Mapping[str, str] = field(default_factory=dict)  # hotkey -> ws url or ip:port
    discover_validators: bool = True
    probe_refresh_s: float = 60.0
    health_interval_s: float | None = None  # default: min(2 s, receipt interval)
    backoff_base_s: float = 0.5
    backoff_cap_s: float = 30.0
    host_version: str = HOST_VERSION
    reenroll: frozenset[str] = frozenset()  # transport ids (adb:<serial>) whose pinned identity is forgotten at start


class MinerHost:
    """One miner host process."""

    def __init__(self, options: HostOptions, chain: ChainAdapter, transports: Sequence[PhoneTransport], *,
                 metrics: MinerMetrics | None = None, nonce_store: NonceStore | None = None,
                 trust_resolver: Callable[[], Awaitable[str]] | None = None) -> None:
        self.options = options
        self.chain = chain
        self.metrics = metrics or MinerMetrics()
        self.boot_ms = wall_ms()
        timing = options.timing
        hotkey = options.signer.hotkey_ss58
        self.hotkey = hotkey
        self.clock = GatewayClock()
        self.store = MinerStore(options.state_dir / STORE_FILE)
        health_s = options.health_interval_s or max(0.1, min(2.0, timing.receipt_interval_s))
        self.fleet = Fleet(transports, miner_hotkey=hotkey, host=options.host, health_interval_s=health_s,
                           health_timeout_s=max(1.0, timing.action_timeout_s),
                           probe_interval_s=timing.probe_interval_s, pins=self.store, reenroll=options.reenroll)
        self.sessions = SessionManager(
            self.fleet, self.store, miner_hotkey=hotkey, clock=self.clock,
            receipt_interval_s=timing.receipt_interval_s,
            expiry_grace_ms=int(timing.lease_reconnect_grace_s * 1000),
            skew_tolerance_ms=timing.clock_skew_tolerance_ms,
            start_timeout_s=max(1.0, timing.provision_timeout_s - START_MARGIN_S),
            end_timeout_s=max(5.0, timing.end_receipt_timeout_s * 4), metrics=self.metrics,
        )
        self.attestor = Attestor(chain, self.fleet, self.store, signer=options.signer, netuid=options.netuid,
                                 attest_period_blocks=timing.attest_period_blocks, publish=self._publish_bundle,
                                 retry_s=max(0.5, min(10.0, timing.receipt_interval_s * 4)), metrics=self.metrics)
        nonce_timeout_s = max(1.0, timing.probe_timeout_s * 2)
        self.hub = HubClient(options.gateway_url, signer=options.signer, gateway_hotkey=options.gateway_hotkey,
                             fleet=self.fleet, sessions=self.sessions, store=self.store, clock=self.clock,
                             bundles=self.attestor.bundles, host_version=options.host_version,
                             boot_ms=self.boot_ms, nonce_timeout_s=nonce_timeout_s, backoff=self._backoff(),
                             trust_resolver=trust_resolver, metrics=self.metrics,
                             plaintext_bundles=options.plaintext_bundles)
        self.probes = ProbeManager(chain, netuid=options.netuid, signer=options.signer, fleet=self.fleet,
                                   bundles=self.attestor.bundles, host_version=options.host_version,
                                   boot_ms=self.boot_ms, static=options.static_validators,
                                   discover=options.discover_validators, refresh_s=options.probe_refresh_s,
                                   nonce_timeout_s=nonce_timeout_s, probe_interval_s=timing.probe_interval_s,
                                   backoff_factory=self._backoff, metrics=self.metrics,
                                   plaintext_bundles=options.plaintext_bundles)
        self.permits = PermitCache(chain, options.netuid, extra=options.static_validators.keys())
        self._nonce_store = nonce_store
        self._nonce_timeout_s = nonce_timeout_s
        self._tasks = TaskSet("host")
        self._servers: list[AsgiServer] = []
        self.status_server: AsgiServer | None = None
        self.public_server: AsgiServer | None = None
        self._started = False
        self._chain_ok = False
        self.fleet.add_listener(self._on_phone_event)

    def _backoff(self) -> Backoff:
        return Backoff(base_s=self.options.backoff_base_s, cap_s=self.options.backoff_cap_s)

    # ------------------------------------------------------------------ lifecycle

    async def start(self) -> None:
        """Bring everything up (returns once the loops run).

        Raises:
            NetworkMismatch: the chain is not the network's (a dev network on Finney or testnet, or the other way).
        """
        if self._started:
            return
        check_chain_matches_network(self.options.network, await self.chain.genesis_hash())
        self._started = True
        await self.store.open()
        await self.fleet.start()
        await self.sessions.restore()
        self._tasks.spawn_supervised(self.fleet.run_health, name="health")
        self._tasks.spawn_supervised(self.attestor.run, name="attest")
        self._tasks.spawn_supervised(self.hub.run, name="hub")
        self._tasks.spawn_supervised(self.probes.run, name="probes")
        await self._start_servers()
        log.info("miner host started", extra={"event": "host_started", "miner_hotkey": self.hotkey,
                                              "phones": len(self.fleet.phones)})

    async def _start_servers(self) -> None:
        opts = self.options
        if opts.status_listen:
            app = create_status_app(status=self.status, ready=self.ready, registry=self.metrics.registry,
                                    metrics_token=opts.metrics_token)
            self.status_server = AsgiServer(app, opts.status_listen, name="status")
            await self.status_server.start()
            self._servers.append(self.status_server)
        if opts.public_listen:
            app = create_public_app(miner_hotkey=self.hotkey, fleet=self.fleet,
                                    bundles=self.attestor.bundles if opts.plaintext_bundles else None,
                                    permits=self.permits, nonce_timeout_s=self._nonce_timeout_s,
                                    nonce_store=self._nonce_store)
            self.public_server = AsgiServer(app, opts.public_listen, name="public")
            await self.public_server.start()
            self._servers.append(self.public_server)
            self._tasks.spawn(self._advertise(), name="advertise")

    async def _advertise(self) -> None:
        """Publish the public endpoint with ``serve_endpoint`` (retried while the chain is unavailable)."""
        opts = self.options
        assert opts.public_listen is not None and self.public_server is not None
        listen = opts.public_listen
        if listen.endswith(":0"):
            listen = f"{listen.rsplit(':', 1)[0]}:{self.public_server.port}"
        endpoint = advertised_endpoint(listen, opts.public_url)
        if endpoint is None:
            log.warning("public endpoint has no concrete IP to advertise (set miner.public_url)",
                        extra={"event": "advertise_skipped"})
            return
        backoff = self._backoff()
        while True:
            try:
                result = await self.chain.serve_endpoint(opts.netuid, endpoint[0], endpoint[1], opts.signer)
            except ChainError as exc:
                delay = backoff.next_delay()
                log.warning("serve_endpoint failed (%s), retry in %.1f s", type(exc).__name__, delay)
                await asyncio.sleep(delay)
                continue
            if result.success:
                log.info("public endpoint advertised", extra={"event": "endpoint_served", "block": result.block})
            else:
                log.error("serve_endpoint rejected: %s", result.message, extra={"event": "endpoint_rejected",
                                                                                 "reason": result.message})
            return

    async def stop(self) -> None:
        """Stop every loop and server, close phones and the store. Idempotent."""
        if not self._started:
            return
        self._started = False
        for server in reversed(self._servers):
            await server.stop()
        self._servers.clear()
        await self._tasks.cancel_all()
        await self.sessions.close()
        await self.fleet.close()
        await self.store.close()
        log.info("miner host stopped", extra={"event": "host_stopped"})

    async def run_until(self, stop: asyncio.Event) -> None:
        """Start, wait for ``stop``, then shut down cleanly (also on cancellation)."""
        try:
            await self.start()
            await stop.wait()
        finally:
            await asyncio.shield(self.stop())

    async def __aenter__(self) -> MinerHost:
        await self.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.stop()

    # ------------------------------------------------------------------ fan-out to links

    async def broadcast(self, model: WireModel) -> None:
        """Send a message on the hub and every probe link that is up (a bundle only on links that carry bundles)."""
        sends = [self.probes.broadcast(model)]
        if self.hub.carries_bundles or not isinstance(model, BundlePush):
            sends.append(self.hub.send(model))
        await asyncio.gather(*sends)

    async def _publish_bundle(self, bundle: AttestationBundle) -> None:
        await self.broadcast(BundlePush(bundle=bundle))

    async def _on_phone_event(self, event: PhoneEvent) -> None:
        self._update_phone_gauges()
        if event.kind is PhoneEventKind.GONE and event.device_pub:
            await self.broadcast(DeviceGone(device_pub=event.device_pub))
            return
        phone = event.phone
        if phone.enrolled:
            await self.broadcast(DeviceUpdate(device=phone.announcement(self.fleet.host_info)))

    def _update_phone_gauges(self) -> None:
        for state in PhoneState:
            count = sum(1 for p in self.fleet.phones if p.state is state)
            self.metrics.phones.set(count, state=state.value)

    # ------------------------------------------------------------------ status

    async def ready(self) -> Mapping[str, bool]:
        """Readiness checks: chain reachable, hub connected, at least one phone enrolled and online, and the
        attestation loop done with the current or the previous attestation period."""
        head: int | None = None
        try:
            async with asyncio.timeout(3.0):
                head = await self.chain.current_block()
            self._chain_ok = True
        except (ChainError, TimeoutError):
            self._chain_ok = False
        attested = self.attestor.completed_period
        current = None if head is None else head // self.options.timing.attest_period_blocks
        attest_ok = attested is not None and current is not None and attested >= current - 1
        return {"chain": self._chain_ok, "hub": self.hub.connected, "phones": bool(self.fleet.ready()),
                "attest": attest_ok}

    async def status(self) -> dict[str, Any]:
        """The ``/v1/status`` document (no secrets)."""
        self._update_phone_gauges()
        phones = []
        for phone in self.fleet.phones:
            health = phone.health
            phones.append({
                "label": phone.label, "state": phone.state.value, "device_pub": phone.device_pub,
                "model": phone.spec.model if phone.spec else None, "status": phone.status.value,
                "lease_id": phone.lease_id, "refused_reason": phone.refused_reason,
                "battery_pct": health.battery_pct if health else None,
                "attested_period": (b.attest_period if (b := self.attestor.bundle_for(phone.device_pub or ""))
                                    else None),
            })
        links = [self.hub.status(), *self.probes.statuses()]
        outbox = await self.store.outbox_size() if self._started else 0
        return {
            "miner_hotkey": self.hotkey, "netuid": self.options.netuid, "host_version": self.options.host_version,
            "boot_ms": self.boot_ms, "now_ms": int(time.time() * 1000),
            "attest_period": self.attestor.period,
            "gateway_clock_offset_ms": self.clock.offset_ms,
            "phones": phones,
            "links": [{"name": s.name, "url": s.url, "state": s.state.value, "peer_hotkey": s.peer_hotkey,
                       "connected_since_ms": s.connected_since_ms, "connects": s.connects,
                       "last_error": s.last_error} for s in links],
            "leases": [{"lease_id": v.lease_id, "device_pub": v.device_pub, "last_seq": v.last_seq,
                        "served_ms": v.served_ms, "expires_ms": v.expires_ms, "streaming": v.streaming}
                       for v in self.sessions.views()],
            "outbox": outbox,
            "hub_connected": self.hub.state is LinkState.CONNECTED,
        }
