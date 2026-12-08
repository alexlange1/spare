"""Assembly of the validator process: one object that owns the store, the chain, every checker and the HTTP app.

:meth:`ValidatorService.start` refuses a chain that is not the configured network's
(:func:`~spare.config.check_chain_matches_network`) and the simulation trust root on a chain whose genesis is
Finney's or testnet's (``TrustAnchors.from_settings`` raises), opens the store and builds the components.
:meth:`ValidatorService.run` runs every loop in one task group until the stop event is set, each under a
:class:`~spare.validator.loops.LoopSupervisor` that restarts a loop that fails (readiness reports such loops), then
:meth:`ValidatorService.close` shuts everything down. All state that matters lives in the store, so a restart
resumes from the chain cursor without double counting anything.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import uvicorn
from fastapi import FastAPI

from ..attestation.bundle import VerifierConfig
from ..attestation.roots import TrustAnchorError, TrustAnchors
from ..attestation.status import StatusListClient
from ..chain import chain_from_settings
from ..chain.adapter import ChainAdapter, ChainError
from ..chain.keys import KeyBundle, bundle_from_spec
from ..config import NetworkMismatch, Settings, check_chain_matches_network
from ..net.btauth import InMemoryNonceStore
from ..protocol.ledger import card_usage_delay
from ..protocol.status import ValidatorStatus
from .bundles import BundleService
from .chainwatch import MIN_MISS_REFRESH_S, ChainWatcher, MetagraphCache
from .check_page import CheckPages
from .devicesets import DeviceSetResolver
from .gateway_client import GatewayClient
from .hidden_jobs import HiddenJobRunner, HiddenJobSettings
from .ledger_check import LedgerChecker, LedgerCheckSettings
from .loops import LoopSupervisor, run_periodic
from .probe_server import ProbeHub
from .probes import Prober
from .retention import Pruner
from .runner import WeightRunner
from .status_api import EmbeddedServer, create_app, parse_listen
from .store import META_LAST_STATUS, ValidatorStore

logger = logging.getLogger(__name__)

STORE_FILE = "validator.sqlite3"
API_KEY_FILE = "renter_api_key"
STATUS_LIST_REFRESH_S = 3600.0
RELAY_BUNDLES_S = 60.0
PRUNE_MIN_INTERVAL_S = 60.0  # the store is pruned once per ledger period, at most once a minute
STATUS_CACHE_S = 2.0  # GET /v1/status is public: one document serves every request for this long
DEVICE_TTL_PERIODS = 3  # announcements not refreshed for this many attestation periods are forgotten
PROBE_ROUNDS_LATE = 3  # not ready when no probe round ended for this many probe intervals


class ValidatorStartupError(RuntimeError):
    """The validator refuses to start with this configuration."""


@dataclass(frozen=True)
class ServiceOptions:
    """Injection points for tests and the CLI (defaults come from :class:`~spare.config.Settings`)."""

    chain: ChainAdapter | None = None
    signer: KeyBundle | None = None
    sim_root_spki_sha256: str | None = None
    status_client: StatusListClient | None = None
    gateway_transport: httpx.AsyncBaseTransport | None = None
    public_transport: httpx.AsyncBaseTransport | None = None
    state_dir: Path | None = None
    serve_http: bool = True
    clock_ms: Callable[[], int] | None = None  # gateway-clock milliseconds (tests drive a synthetic clock)


def signer_from_settings(settings: Settings) -> KeyBundle:
    """The validator hotkey from ``settings.validator.key`` (:func:`~spare.chain.keys.bundle_from_spec`: a dev URI
    on dev networks, or a wallet whose coldkey stays locked)."""
    spec = settings.validator.key
    if spec is None:
        raise ValidatorStartupError("set validator.key (SPARE_VALIDATOR__KEY__DEV_URI or a wallet)")
    return bundle_from_spec(spec, settings)


class ValidatorService:
    """The whole validator. Use ``await start()``, then ``await run(stop)``, then ``await close()``."""

    def __init__(self, settings: Settings, options: ServiceOptions | None = None) -> None:
        self.settings = settings
        self.options = options or ServiceOptions()
        self.timing = settings.timing
        self.chain: ChainAdapter = self.options.chain or chain_from_settings(settings)
        self.signer = self.options.signer or signer_from_settings(settings)
        self.state_dir = self.options.state_dir or settings.state_dir("validator")
        self.store = ValidatorStore(self.state_dir / STORE_FILE)
        self.loops: LoopSupervisor | None = None
        self._started = False
        self._status: tuple[float, ValidatorStatus] | None = None  # (monotonic time, document)
        self._status_lock = asyncio.Lock()
        self._resolved_at: tuple[int, int] | None = None  # (sd1 commitments, verdicts) seen by the last resolve

    @property
    def hotkey(self) -> str:
        return self.signer.hotkey_ss58

    # ------------------------------------------------------------------ startup

    async def start(self) -> None:
        """Connect, check the trust anchors against the chain's genesis, open the store, build components."""
        await self.chain.connect()
        genesis = await self.chain.genesis_hash()
        try:
            check_chain_matches_network(self.settings.network, genesis)
            anchors = TrustAnchors.from_settings(self.settings, genesis,
                                                 sim_root_spki_sha256=self.options.sim_root_spki_sha256)
        except (NetworkMismatch, TrustAnchorError) as exc:
            await self.chain.close()
            raise ValidatorStartupError(str(exc)) from exc
        block_s = await self.chain.block_time_s()
        await self.store.open()
        self._build(anchors, block_s)
        self._started = True
        logger.info("validator started", extra={"event": "validator_started", "netuid": self.settings.netuid,
                                                "anchors": anchors.mode})

    def _build(self, anchors: TrustAnchors, block_s: float) -> None:
        settings, timing = self.settings, self.timing
        self.config = VerifierConfig.from_settings(settings, anchors)
        self.status_list = self.options.status_client or StatusListClient.from_settings(settings)
        # a registration shows only in a new block: misses refresh at most once a block
        self.metagraph = MetagraphCache(self.chain, settings.netuid,
                                        min_miss_refresh_s=max(MIN_MISS_REFRESH_S, block_s))
        self.gateway = GatewayClient(settings.gateway_url, relay_signer=self.signer,
                                     gateway_hotkey=self._gateway_hotkey, transport=self.options.gateway_transport)
        self.bundles = BundleService(
            self.store, self.chain, config=self.config, status=self.status_list,
            device_ttl_ms=int(DEVICE_TTL_PERIODS * timing.attest_period_blocks * block_s * 1000))
        self.hub = ProbeHub(signer=self.signer, netuid=settings.netuid, on_bundle=self.bundles.submit,
                            on_announce=self.bundles.announce, on_gone=self.bundles.gone, ping_s=timing.hub_ping_s)
        self.devicesets = DeviceSetResolver(self.store, attest_period_blocks=timing.attest_period_blocks)
        self.prober = Prober(self.store, self.hub, self.gateway, self.metagraph, signer=self.signer,
                             timeout_s=timing.probe_timeout_s, period_ms=timing.ledger_period_ms,
                             current_attest_period=self.current_attest_period,
                             public_transport=self.options.public_transport, clock_ms=self.options.clock_ms)
        key_file = settings.validator.renter_api_key_file or self.state_dir / API_KEY_FILE
        self.check_pages = CheckPages()
        self.hidden_jobs = HiddenJobRunner(
            self.store, self.gateway, settings=HiddenJobSettings.from_settings(settings), pages=self.check_pages,
            api_key_file=key_file, current_attest_period=self.current_attest_period,
            excluded_hotkeys=lambda: frozenset(h for h in (self._owner_hotkey(),) if h), clock_ms=self.options.clock_ms)
        ledger_settings = LedgerCheckSettings(
            netuid=settings.netuid, period_ms=timing.ledger_period_ms,
            commit_deadline_ms=int(timing.commit_deadline_s * 1000),
            receipt_interval_ms=int(timing.receipt_interval_s * 1000), tolerance_ms=timing.clock_skew_tolerance_ms,
            settlement_periods=timing.settlement_periods, window_periods=timing.window_periods,
            buyback_interval_periods=timing.buyback_interval_periods,
            dev_network=settings.is_dev_network, expected_gateway_key=settings.gateway_key,
            expected_buyback_coldkey=settings.buyback_coldkey)
        self.ledger = LedgerChecker(self.store, self.gateway, self.metagraph, settings=ledger_settings,
                                    clock_ms=self.options.clock_ms)
        self.watcher = ChainWatcher(self.chain, self.store, netuid=settings.netuid,
                                    attest_period_blocks=timing.attest_period_blocks,
                                    backfill_blocks=self._backfill_blocks(block_s), owner_hotkey=self._owner_hotkey)
        self.watcher.listeners.append(self._on_scan)
        self.runner = WeightRunner(self.store, self.chain, self.devicesets, settings=settings, signer=self.signer,
                                   buyback_coldkey=self._buyback_coldkey,
                                   gateway_reachable=lambda: self.ledger.gateway_reachable,
                                   head=lambda: self.watcher.last_finalized)
        self.pruner = Pruner(self.store, self.runner, timing)
        self.app: FastAPI = create_app(self.hub, self_hotkey=self.hotkey, allowed=self.metagraph.is_registered,
                                       status=self.status, ready=self.ready, check_pages=self.check_pages,
                                       nonce_store=InMemoryNonceStore(),
                                       metrics_token=settings.validator.metrics_token)

    def _backfill_blocks(self, block_s: float) -> int:
        """Blocks to scan back on a first start: the scoring window, the card periods behind it (their burns) and two
        attestation periods."""
        timing = self.timing
        card_delay = card_usage_delay(timing.buyback_interval_periods, timing.settlement_periods)
        window_s = (timing.window_periods + timing.settlement_periods + 2 + card_delay) * timing.ledger_period_s
        return int(window_s / max(block_s, 0.001)) + 2 * timing.attest_period_blocks

    # ------------------------------------------------------------------ helpers used by components

    async def current_attest_period(self) -> int:
        return await self.chain.current_block() // self.timing.attest_period_blocks

    def _owner_hotkey(self) -> str | None:
        view = self.metagraph.view
        return self.settings.owner_hotkey or (view.owner_hotkey if view is not None else None)

    def _gateway_hotkey(self) -> str | None:
        return self._owner_hotkey()

    def _buyback_coldkey(self) -> str | None:
        return self.ledger.buyback_coldkey or self.settings.buyback_coldkey

    async def _on_scan(self) -> None:
        """After a chain scan step: try the open device-set commitments again if a commitment or a verdict came in
        since the last try."""
        seen = (self.watcher.device_sets_seen, self.bundles.verdicts_stored)
        if seen == self._resolved_at:
            return
        await self.devicesets.resolve_pending((self.watcher.last_finalized or 0) // self.timing.attest_period_blocks)
        self._resolved_at = seen

    async def status(self) -> ValidatorStatus:
        """The status document: live once a round ran, else the one persisted before the last restart. One document
        serves every request for :data:`STATUS_CACHE_S`; requests that arrive while it is made wait for it."""
        async with self._status_lock:
            now = time.monotonic()
            if self._status is not None and now - self._status[0] < STATUS_CACHE_S:
                return self._status[1]
            stored = await self.store.get_meta(META_LAST_STATUS) if self.runner.last_round is None else None
            document = ValidatorStatus.model_validate_json(stored) if stored is not None else await self.runner.status()
            self._status = (now, document)
            return document

    async def ready(self) -> dict[str, bool]:
        """Chain scan caught up and no block range of its history unread (``chain_history``), gateway reachable, no
        loop waiting to be restarted after a crash, and a probe round ended within the last
        :data:`PROBE_ROUNDS_LATE` probe intervals (``probes``)."""
        return {"chain": await self.watcher.caught_up(), "chain_history": not await self.store.scan_gaps(),
                "gateway": self.ledger.gateway_reachable, "loops": self.loops is None or not self.loops.down,
                "probes": self.prober.round_age_s() < PROBE_ROUNDS_LATE * self.timing.probe_interval_s}

    async def advertise(self) -> None:
        """Publish the probe endpoint (``validator.public_url``) as this hotkey's axon if it changed."""
        parts = urlsplit(self.settings.validator.public_url)
        if not parts.hostname or not parts.port:
            logger.warning("validator.public_url has no host:port, the probe link is not advertised")
            return
        ip = await asyncio.to_thread(_resolve_ip, parts.hostname)
        endpoint = f"[{ip}]:{parts.port}" if ":" in ip else f"{ip}:{parts.port}"
        neuron = (await self.metagraph.get(force=True)).by_hotkey(self.hotkey)
        if neuron is None:
            logger.error("validator hotkey is not registered: cannot advertise", extra={"event": "not_registered"})
            return
        if neuron.axon == endpoint:
            return
        result = await self.chain.serve_endpoint(self.settings.netuid, ip, parts.port, self.signer)
        log = logger.info if result.success else logger.warning
        log("probe endpoint %s %s", endpoint, "advertised" if result.success else f"refused: {result.message}",
            extra={"event": "endpoint_advertised"})

    # ------------------------------------------------------------------ running

    async def run(self, stop: asyncio.Event) -> None:
        """Run every loop until ``stop`` is set (each restarted after a crash, :class:`LoopSupervisor`)."""
        if not self._started:
            raise RuntimeError("start() the validator first")
        timing = self.timing
        block_s = await self.chain.block_time_s()
        try:
            await self.advertise()
        except (ChainError, OSError, ValueError) as exc:
            logger.warning("probe endpoint not advertised: %s", exc)
        loops: dict[str, Callable[[], Awaitable[object]]] = {
            "chainwatch": lambda: self.watcher.run(stop, interval_s=block_s),
            "bundles": lambda: self.bundles.run(stop, interval_s=max(1.0, block_s * 2)),
            "status-list": lambda: run_periodic("status-list", stop, STATUS_LIST_REFRESH_S,
                                                self.bundles.refresh_status_list),
            "relay-bundles": lambda: run_periodic("relay-bundles", stop, RELAY_BUNDLES_S,
                                                  lambda: self.bundles.fetch_relay(self.gateway)),
            "probes": lambda: run_periodic("probes", stop, timing.probe_interval_s, self.prober.probe_all),
            "hidden-jobs": lambda: self.hidden_jobs.run(stop),
            "ledger": lambda: run_periodic("ledger", stop, max(1.0, timing.ledger_period_s / 4),
                                           self.ledger.check_once),
            "weights": lambda: run_periodic("weights", stop, max(1.0, block_s * 4), self.runner.maybe_set_weights),
            "prune": lambda: run_periodic("prune", stop, max(PRUNE_MIN_INTERVAL_S, timing.ledger_period_s),
                                          self.pruner.prune_once),
        }
        if self.options.serve_http:
            loops["http"] = lambda: self._serve_http(stop)
        self.loops = LoopSupervisor(stop)
        async with asyncio.TaskGroup() as group:
            for name, loop in loops.items():
                group.create_task(self.loops.run(name, loop), name=name)

    async def _serve_http(self, stop: asyncio.Event) -> None:
        host, port = parse_listen(self.settings.validator.listen)
        server = EmbeddedServer(uvicorn_config(self.app, host, port))
        task = asyncio.create_task(server.serve(), name="uvicorn")
        try:
            await stop.wait()
        finally:
            self.hub.begin_shutdown()  # uvicorn closes the probe links: nonces pending on them reached no phone
            server.should_exit = True
            await task

    async def close(self) -> None:
        """Release every resource (idempotent)."""
        if self._started:
            await self.hub.close_all()
            await self.prober.aclose()
            await self.gateway.aclose()
            self._started = False
        await self.store.close()
        await self.chain.close()
        logger.info("validator stopped", extra={"event": "validator_stopped"})


def uvicorn_config(app: FastAPI, host: str, port: int) -> uvicorn.Config:
    """The embedded server's config: no lifespan, no access log (requests are logged by the app's events)."""
    return uvicorn.Config(app, host=host, port=port, lifespan="off", log_config=None, access_log=False,
                          ws_max_size=8 * 1024 * 1024, ws_per_message_deflate=False)


def _resolve_ip(host: str) -> str:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)[0][4][0]
