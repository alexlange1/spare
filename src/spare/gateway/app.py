"""Builds the gateway: :func:`create_app` wires every service into one FastAPI app (ARCHITECTURE §7).

The lifespan connects the chain, refuses a chain that is not the configured network's
(:func:`~spare.config.check_chain_matches_network`), opens the database, pins the attestation trust anchors to the
connected chain's genesis, loads the status list, recovers open leases, starts the background loops (lease timers,
ledger writer, buyback burns, gamma poller, metagraph refresh, attestation-period refresh, status-list refresh,
hub pings, phone liveness (:mod:`spare.gateway.liveness`), heartbeat) and enters the MCP session manager. Shutdown
closes host sockets (leases survive for the reconnect grace and are recovered on the next start), stops every loop
and closes the database. The server marks the gateway as stopping (:func:`begin_shutdown`) before it closes any
socket, so the leases a shutdown cuts off end ``gateway_shutdown``, never as a phone's failure.

Without a status list no bundle can be verified, so a failed first fetch is retried within seconds (backing off
to :data:`STATUS_LIST_RETRY_MAX_S`), ``/readyz`` reports ``status_list`` false meanwhile, and every new list
verifies the bundles that waited for it.

Request bodies are capped at :data:`MAX_BODY_BYTES` (renter bodies are a few KiB at most; the Stripe webhook has
its own cap), so a large upload is refused before it is read in full, parsed or authenticated.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator, Sequence
from pathlib import Path

import httpx
from fastapi import FastAPI, WebSocket

from ..attestation.bundle import VerifierConfig
from ..attestation.roots import TrustAnchors
from ..attestation.status import StatusList, StatusListClient
from ..chain import chain_from_settings
from ..chain.adapter import ChainAdapter, ChainError
from ..config import NetworkMismatch, Settings, check_chain_matches_network
from ..net.btauth import InMemoryNonceStore
from ..obs import ops_router
from ..protocol.hub import HUB_PATH
from ..protocol.status import NetworkStats
from ..protocol.trust import TrustInfo
from .api import renter_router
from .auth import Auth
from .billing import Billing
from .buyback import BuybackService
from .context import Gateway
from .db import Database
from .errors import install_error_handlers
from .hub import AbortableWebSockets, Hub
from .keys import GatewayKeys, load_keys, load_pepper
from .leases import LeaseService
from .ledger_api import ledger_router
from .ledger_writer import LedgerWriter
from .liveness import Liveness
from .mcp_server import build_mcp, mcp_http_app
from .neurons import NeuronCache
from .rails import CardRail, FakeRail, GammaRail
from .registry import Registry
from .relay import MIN_NONCE_WAIT_S, relay_router
from .stats import StatsService
from .stream import StreamHub, stream_origins
from .trust import build_trust
from .util import Clock, TaskSupervisor, wall_clock_ms

log = logging.getLogger(__name__)

DB_FILE = "gateway.sqlite3"
META_ALIVE = "alive_ms"
HEARTBEAT_S = 1.0
STATUS_LIST_REFRESH_S = 3600.0
STATUS_LIST_RETRY_MIN_S = 5.0  # while there is no status list at all
STATUS_LIST_RETRY_MAX_S = 300.0
SHUTDOWN_GRACE_S = 3.0
MAX_BODY_BYTES = 64 * 1024  # every renter, relay and MCP request body; the largest field is type_text (2000 chars)


def create_app(
    settings: Settings,
    chain: ChainAdapter | None = None,
    *,
    keys: GatewayKeys | None = None,
    anchors: TrustAnchors | None = None,
    sim_root_spki_sha256: str | None = None,
    status_lists: StatusListClient | None = None,
    stripe_transport: httpx.AsyncBaseTransport | None = None,
    clock: Clock = wall_clock_ms,
    state_dir: Path | None = None,
    allowed_origins: Sequence[str] | None = None,
    trust_file: Path | None = None,
    manage_chain: bool = True,
) -> FastAPI:
    """The gateway app.

    ``chain`` defaults to :func:`spare.chain.chain_from_settings`. ``anchors`` default to
    ``TrustAnchors.from_settings`` with the chain's genesis (the sim root pin is ``sim_root_spki_sha256`` when given,
    else ``Settings.sim_root_spki_sha256``). ``status_lists`` defaults to ``StatusListClient.from_settings``. The
    live-screen socket accepts the origin of ``GatewayConfig.public_url``, ``GatewayConfig.allowed_origins`` and
    ``allowed_origins``. ``trust_file`` (default ``GatewayConfig.trust_file``) holds the owner-signed trust
    message (required off dev networks). With ``manage_chain`` the app connects and closes the chain itself.

    Raises:
        GatewayConfigError: keys, pepper or trust statement are missing or inconsistent.
    """
    chain = chain if chain is not None else chain_from_settings(settings)
    keys = keys if keys is not None else load_keys(settings)
    state = state_dir if state_dir is not None else settings.state_dir("gateway")
    trust_file = trust_file if trust_file is not None else settings.gateway.trust_file
    gw = _build(settings, chain, keys, clock, state, status_lists, stripe_transport, allowed_origins, trust_file)
    mcp = build_mcp(gw)

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await _startup(gw, anchors, sim_root_spki_sha256, manage_chain)
        try:
            async with mcp.session_manager.run():
                yield
        finally:
            await _shutdown(gw, manage_chain)

    app = FastAPI(title="Spare gateway", version="1", lifespan=lifespan, max_body_size=MAX_BODY_BYTES)
    app.add_middleware(AbortableWebSockets)  # the hub aborts sockets whose host stopped reading
    app.state.gateway = gw
    install_error_handlers(app)
    app.include_router(ops_router(ready=lambda: _readiness(gw), metrics_token=settings.gateway.metrics_token))
    app.include_router(renter_router(gw))
    app.include_router(relay_router(owner_hotkey=keys.owner_hotkey, registry=gw.registry, hub=gw.hub,
                                    allowed=gw.relay_allowed, nonce_wait_s=2 * settings.timing.probe_timeout_s,
                                    probe_interval_s=settings.timing.probe_interval_s, nonce_store=gw.nonce_store))
    app.include_router(ledger_router(gw.ledger, gw.db))

    @app.get("/v1/network/stats", response_model=NetworkStats, tags=["public"])
    async def network_stats() -> NetworkStats:
        return await gw.stats.stats()

    @app.get("/v1/trust", response_model=TrustInfo, tags=["public"])
    async def trust() -> TrustInfo:
        return gw.trust

    @app.websocket(HUB_PATH)
    async def hub(ws: WebSocket) -> None:
        await gw.hub.serve(ws)

    app.mount("/", mcp_http_app(mcp, settings.gateway.public_url))  # last: "/" matches every other path
    return app


def _build(settings: Settings, chain: ChainAdapter, keys: GatewayKeys, clock: Clock, state: Path,
           status_lists: StatusListClient | None, stripe_transport: httpx.AsyncBaseTransport | None,
           allowed_origins: Sequence[str] | None, trust_file: Path | None) -> Gateway:
    timing = settings.timing
    pepper = load_pepper(settings, state)
    db = Database(state / DB_FILE)
    supervisor = TaskSupervisor()
    nonce_store = InMemoryNonceStore()
    lists = status_lists if status_lists is not None else StatusListClient.from_settings(settings)
    billing = Billing(db, settings.economics, clock, settings.gateway.rails)
    price = settings.economics.price_uusd_per_min
    registry = Registry(chain, clock, lambda: _status_list(lists), attest_period_blocks=timing.attest_period_blocks,
                        price_uusd_per_min=price, offline_ttl_ms=int(timing.lease_reconnect_grace_s * 1000),
                        liveness_window_ms=int(2 * timing.liveness_interval_s * 1000) + timing.clock_skew_tolerance_ms)
    neurons = NeuronCache(chain, settings.netuid, refresh_s=max(2.0, timing.hub_ping_s * 3))
    hub = Hub(settings, registry, clock, owner_hotkey=keys.owner_hotkey, is_registered=neurons.is_registered,
              nonce_store=nonce_store)
    streams = StreamHub(clock, stream_origins(settings.gateway.public_url,
                                              [*settings.gateway.allowed_origins, *(allowed_origins or ())]))
    leases = LeaseService(settings, db, registry, hub, billing, streams, clock, pepper, supervisor,
                          on_alive=registry.mark_alive)  # a lease's start and receipts prove its phone alive
    hub.bind(leases, streams.publish)
    streams.bind(leases.stream_control, leases.is_active)
    ledger = LedgerWriter(settings, db, chain, keys, registry, clock, leases.ledger_lock)
    leases.bind_ledger(ledger.min_open_ms)
    buyback = BuybackService(settings, db, chain, keys, clock, first_period=lambda: ledger.first_period,
                             interval_s=max(0.5, min(6.0, timing.receipt_interval_s * 2)))
    ledger.on_close(buyback.after_close)
    service = settings.effective_service_hotkey or keys.owner_hotkey
    return Gateway(
        settings=settings, chain=chain, db=db, keys=keys, clock=clock, pepper=pepper, auth=Auth(db, pepper, clock),
        billing=billing, fake=FakeRail(settings, db, billing, clock),
        gamma=GammaRail(settings, db, billing, chain, clock, service_hotkey=service,
                        poll_interval_s=max(0.5, min(6.0, timing.receipt_interval_s * 2))),
        card=CardRail(settings, db, billing, clock, ledger_lock=leases.ledger_lock, min_open_ms=ledger.min_open_ms,
                      transport=stripe_transport), registry=registry,
        neurons=neurons, hub=hub, streams=streams, leases=leases, ledger=ledger, buyback=buyback,
        stats=StatsService(db, registry, ledger, clock, netuid=settings.netuid, price_uusd_per_min=price),
        trust=build_trust(settings, keys, trust_file), supervisor=supervisor, status_lists=lists,
        nonce_store=nonce_store)


def begin_shutdown(app: FastAPI) -> None:
    """Tell the gateway of ``app`` that it is stopping, before the server closes any socket
    (:class:`spare.gateway.main.GatewayServer`): leases the shutdown cuts off then end ``gateway_shutdown``, which is
    never a phone's failure. The lifespan's shutdown, which runs only after the server closed every connection, calls
    it too."""
    gateway: Gateway = app.state.gateway
    gateway.leases.begin_shutdown()


def _status_list(client: StatusListClient | None) -> StatusList | None:
    return client.current if client is not None else None


async def _startup(gw: Gateway, anchors: TrustAnchors | None, sim_root: str | None, manage_chain: bool) -> None:
    if manage_chain:
        await gw.chain.connect()
    genesis = await gw.chain.genesis_hash()
    try:
        check_chain_matches_network(gw.settings.network, genesis)
    except NetworkMismatch as exc:
        log.error("gateway refuses the chain: %s", exc, extra={"event": "startup_failed"})
        raise
    await gw.db.open()
    trusted = anchors if anchors is not None else TrustAnchors.from_settings(gw.settings, genesis,
                                                                             sim_root_spki_sha256=sim_root)
    gw.registry.configure(VerifierConfig.from_settings(gw.settings, trusted))
    gw.registry.refresh(await gw.chain.current_block(), await gw.chain.finalized_block())  # before hosts connect
    if gw.status_lists is not None:
        await gw.status_lists.refresh()
    await gw.ledger.start()
    async with gw.db.read() as tx:
        alive = await tx.get_meta(META_ALIVE)
        gw.registry.load_keepers(await tx.device_keepers())
    await gw.leases.recover(int(alive) if alive is not None else None)
    await gw.neurons.refresh()
    gw.chain_ok = True
    sup = gw.supervisor
    sup.start("lease_timers", gw.leases.run_timers)
    sup.start("ledger", gw.ledger.run)
    sup.start("neurons", gw.neurons.run)
    sup.start("hub_ping", gw.hub.ping_loop)
    timing = gw.settings.timing
    liveness = Liveness(gw.registry, gw.hub, gw.clock, requester=gw.keys.gateway_key,
                        interval_s=timing.liveness_interval_s,
                        wait_s=max(MIN_NONCE_WAIT_S, 2 * timing.probe_timeout_s))
    sup.start("liveness", liveness.run)
    sup.start("attest_period", lambda: _attest_period_loop(gw))
    sup.start("heartbeat", lambda: _heartbeat_loop(gw))
    if gw.gamma.enabled:
        sup.start("gamma", gw.gamma.run)
    if gw.buyback.enabled:
        sup.start("buyback", gw.buyback.run)
    lists = gw.status_lists
    if lists is not None:
        sup.start("status_list", lambda: _status_list_loop(gw, lists))
    log.info("gateway started", extra={"event": "gateway_started", "owner_hotkey": gw.keys.owner_hotkey,
                                       "netuid": gw.settings.netuid, "network": gw.settings.network.value})


async def _shutdown(gw: Gateway, manage_chain: bool) -> None:
    gw.leases.begin_shutdown()  # normally already set by the server (begin_shutdown), before it closed the sockets
    try:
        await gw.hub.close_all()
        await gw.supervisor.stop()
        await _persist_keepers(gw)
        await gw.leases.shutdown(SHUTDOWN_GRACE_S)
    finally:  # the database and the chain are released even if a step failed
        await gw.db.close()
        if manage_chain:
            await gw.chain.close()
    log.info("gateway stopped", extra={"event": "gateway_stopped"})


async def _attest_period_loop(gw: Gateway) -> None:
    """Advance the registry to the chain head as blocks arrive (a new attestation period re-evaluates admission)
    and verify the bundles that wait (anchor not produced yet, chain or status list unavailable before)."""
    blocks = gw.settings.timing.attest_period_blocks
    try:
        block_time = await gw.chain.block_time_s()
    except ChainError:
        block_time = 12.0
    interval = max(0.25, min(5.0, blocks * block_time / 8))
    while True:
        try:
            gw.registry.refresh(await gw.chain.current_block(), await gw.chain.finalized_block())
            await gw.registry.reverify()
        except ChainError as exc:
            log.warning("attestation period refresh failed: %s", type(exc).__name__,
                        extra={"event": "attest_refresh_failed"})
        await asyncio.sleep(interval)


async def _heartbeat_loop(gw: Gateway) -> None:
    """Persist the gateway's last alive time (restart recovery) and probe the chain (readiness)."""
    while True:
        await _persist_keepers(gw)
        async with gw.db.transaction() as tx:
            await tx.set_meta(META_ALIVE, str(gw.clock()))
        try:
            await gw.chain.current_block()
            gw.chain_ok = True
        except ChainError:
            gw.chain_ok = False
        await asyncio.sleep(HEARTBEAT_S)


async def _persist_keepers(gw: Gateway) -> None:
    """Persist newly chosen device keepers (the duplicate rule must survive a restart)."""
    new = gw.registry.take_new_keepers()
    if new:
        async with gw.db.transaction() as tx:
            for device_id, device_pub, since_ms in new:
                await tx.put_device_keeper(device_id, device_pub, since_ms)


async def _status_list_loop(gw: Gateway, lists: StatusListClient) -> None:
    """Refresh the status list hourly, and every few seconds (backing off) while there is none. Each new list
    verifies the bundles that waited for one or were refused as stale."""
    retry_s = STATUS_LIST_RETRY_MIN_S
    while True:
        if lists.current is None:
            await asyncio.sleep(retry_s)
            retry_s = min(2 * retry_s, STATUS_LIST_RETRY_MAX_S)
        else:
            await asyncio.sleep(STATUS_LIST_REFRESH_S)
        before = lists.current
        if await lists.refresh() is not before:
            retry_s = STATUS_LIST_RETRY_MIN_S
            await gw.registry.reverify(stale_status_list=True)


def _readiness(gw: Gateway) -> dict[str, bool]:
    return {"chain": gw.chain_ok, "ledger": gw.ledger.caught_up, "hub": gw.hub.any_connected,
            "status_list": _status_list(gw.status_lists) is not None}
