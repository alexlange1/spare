"""Probe links to validators (``WS /v1/probe``, docs/ARCHITECTURE.md D8).

Bundles and nonce answers reach every validator directly, so the gateway cannot withhold a miner's proofs.
:class:`ProbeManager` discovers validators on the metagraph (validator permit and a served axon) plus an optional
static list, and keeps one :class:`ProbeLink` per validator: btauth upgrade bound to that validator's hotkey, the
validator's ``ProbeWelcome`` (its hotkey must match and its signature over this connection's btauth nonce must
verify, :func:`~spare.protocol.hub.probe_welcome_preimage`), then ``Hello`` with the enrolled phones, the current
bundles, and ``SignNonce`` -> ``NonceSigned`` and ``Ping`` -> ``Pong`` until the socket drops; reconnects with
backoff. Axons have no TLS: a ``ws://`` link gets bundles only with ``MinerConfig.plaintext_bundles``.

A validator may only ask for nonce signatures bound to its own hotkey on its link, within its nonce budget
(:meth:`~spare.miner.fleet.Fleet.admit_nonce`). Every request is admitted or refused inline as it is read: a refusal is
answered at once (a validator that stops reading stops being read), and only an admitted request gets a signing task,
at most one per phone at a time, so the tasks a link holds are bounded by the phones. Refusals are counted
(``spare_miner_nonce_refusals_total``) and logged at debug level with one summary a minute; a validator whose
requests or messages the host refuses more than :data:`FLOOD_FACTOR` x
:data:`~spare.protocol.hub.NONCES_PER_PROBE_INTERVAL` times per phone within one probe interval floods the link, which
is closed without the reset of its reconnect backoff (:class:`~spare.miner.link.LinkFlooded`).
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from pydantic import TypeAdapter, ValidationError
from websockets.asyncio.client import ClientConnection

from ..chain import ChainError
from ..chain.adapter import ChainAdapter, MetagraphView
from ..chain.keys import KeyBundle
from ..crypto import sr25519
from ..protocol.attest import AttestationBundle
from ..protocol.common import WireModel
from ..protocol.hub import (
    NONCES_PER_PROBE_INTERVAL,
    PROBE_PATH,
    BundlePush,
    Hello,
    Ping,
    Pong,
    ProbeWelcome,
    SignNonce,
    ValidatorMessage,
    probe_welcome_preimage,
)
from .clock import wall_ms
from .fleet import Fleet, nonce_refused
from .link import Backoff, LinkError, LinkFlooded, LinkStatus, TaskSet, WsLink
from .metrics import MinerMetrics

log = logging.getLogger(__name__)

_VALIDATOR_MESSAGE: TypeAdapter[ValidatorMessage] = TypeAdapter(ValidatorMessage)
#: Refusals per phone and probe interval, in units of the nonce budget, beyond which a validator floods its link.
FLOOD_FACTOR = 10
SUMMARY_EVERY_S = 60.0  # refusals and bad messages are logged in at most one line per link this often
WRONG_HOTKEY = "wrong_hotkey"
BAD_MESSAGE = "bad_message"


class _Every:
    """Counts occurrences and says when to log them: at once, then at most once per ``period_s``."""

    def __init__(self, period_s: float = SUMMARY_EVERY_S) -> None:
        self._period_s = period_s
        self._count = 0
        self._logged_at: float | None = None

    def hit(self) -> int:
        """Count one occurrence: the occurrences since the last log line when one is due now, else 0."""
        self._count += 1
        now = time.monotonic()
        if self._logged_at is not None and now - self._logged_at < self._period_s:
            return 0
        self._logged_at = now
        count, self._count = self._count, 0
        return count


def probe_url(endpoint: str) -> str:
    """``ws://<axon>/v1/probe`` for an axon ``ip:port`` / ``[v6]:port``; full ``ws(s)://`` URLs pass through
    (``/v1/probe`` is appended when they have no path)."""
    if endpoint.startswith(("ws://", "wss://")):
        scheme, rest = endpoint.split("://", 1)
        return endpoint if "/" in rest else f"{scheme}://{rest}{PROBE_PATH}"
    if endpoint.startswith(("http://", "https://")):
        return probe_url(endpoint.replace("http", "ws", 1))
    return f"ws://{endpoint}{PROBE_PATH}"


@dataclass(frozen=True)
class ValidatorTarget:
    hotkey: str
    url: str


def validators_from_metagraph(meta: MetagraphView, *, own_hotkey: str) -> dict[str, ValidatorTarget]:
    """Validators with a permit and a served axon (excluding this miner's own hotkey)."""
    targets: dict[str, ValidatorTarget] = {}
    for neuron in meta.neurons:
        if neuron.validator_permit and neuron.axon and neuron.hotkey != own_hotkey:
            targets[neuron.hotkey] = ValidatorTarget(neuron.hotkey, probe_url(neuron.axon))
    return targets


class ProbeLink(WsLink):
    """The probe link to one validator."""

    def __init__(self, target: ValidatorTarget, *, signer: KeyBundle, fleet: Fleet,
                 bundles: Callable[[], list[AttestationBundle]], host_version: str, boot_ms: int,
                 nonce_timeout_s: float = 5.0, probe_interval_s: float = 1.0, backoff: Backoff | None = None,
                 metrics: MinerMetrics | None = None, plaintext_bundles: bool = True) -> None:
        super().__init__(f"probe:{target.hotkey[:10]}", target.url, signer=signer, receiver=target.hotkey,
                         backoff=backoff, plaintext_bundles=plaintext_bundles)
        self.target = target
        self._hotkey = signer.hotkey_ss58
        self._fleet = fleet
        self._bundles = bundles
        self._host_version = host_version
        self._boot_ms = boot_ms
        self._nonce_timeout_s = nonce_timeout_s
        self._probe_interval_s = probe_interval_s
        self._metrics = metrics or MinerMetrics()
        self._handlers = TaskSet(self.name)  # signing tasks: at most one per phone (the fleet's signing slot)
        self._window_start = 0.0  # the current probe interval's refusals, against the flood limit
        self._window_refusals = 0
        self._refusals_log = _Every()
        self._bad_messages_log = _Every()

    async def _session(self, ws: ClientConnection) -> None:
        welcome = await self._recv_json(ws, _VALIDATOR_MESSAGE, timeout_s=self._handshake_timeout_s)
        if not isinstance(welcome, ProbeWelcome):
            raise LinkError(f"expected probe_welcome, got {welcome.type}")
        if welcome.validator_hotkey != self.target.hotkey:
            raise LinkError("the validator answered with another hotkey than it authenticated for")
        signed = probe_welcome_preimage(self._hotkey, self._auth_nonce, welcome.server_time_ms)
        if not sr25519.verify(self.target.hotkey, signed, welcome.signature):
            raise LinkError("the validator's welcome is not signed by its hotkey for this connection")
        hello = Hello(miner_hotkey=self._hotkey, host_version=self._host_version, boot_ms=self._boot_ms,
                      devices=self._fleet.announcements()[:512])
        await self._send_text(ws, hello)
        self._mark_up()
        self._metrics.link_up.set(1, link=self.name)
        self._window_start, self._window_refusals = time.monotonic(), 0
        try:
            if self.carries_bundles:
                for bundle in self._bundles():
                    await self._send_text(ws, BundlePush(bundle=bundle))
            await self._read_loop(ws)
        finally:
            self._metrics.link_up.set(0, link=self.name)
            await self._handlers.cancel_all()

    async def _read_loop(self, ws: ClientConnection) -> None:
        async for raw in ws:
            if isinstance(raw, bytes):
                continue
            try:
                msg = _VALIDATOR_MESSAGE.validate_json(raw)
            except ValidationError:
                if count := self._bad_messages_log.hit():
                    log.warning("%d bad messages from a validator", count,
                                extra={"event": "probe_bad_message", "link": self.name})
                self._refused(BAD_MESSAGE)
                continue
            if isinstance(msg, Ping):
                await self._send_text(ws, Pong(t_ms=wall_ms(), echo_t_ms=msg.t_ms))
            elif isinstance(msg, SignNonce):
                await self._on_sign_nonce(ws, msg)
        raise LinkError("the validator closed the probe link")

    async def _on_sign_nonce(self, ws: ClientConnection, req: SignNonce) -> None:
        """Admit or refuse a request as it is read. An admitted one is signed in its own task, which holds the
        validator's signing slot for the phone until it ends; a refusal is answered here, so a validator that does
        not read its answers is not read either."""
        if req.validator_hotkey != self.target.hotkey:
            reason, error = WRONG_HOTKEY, "validator_hotkey must be the link's own hotkey"
        else:
            refusal = self._fleet.admit_nonce(req)
            if refusal is None:
                task = self._handlers.spawn(self._sign(req), name=f"nonce-{req.req_id}")
                task.add_done_callback(lambda _: self._fleet.release_nonce(req))
                return
            reason = error = refusal
        self._refused(reason)
        self._metrics.nonces.inc(link="probe", ok="false")
        if count := self._refusals_log.hit():
            log.info("refused %d nonce requests (the last one: %s)", count, reason,
                     extra={"event": "nonce_refused", "link": self.name, "reason": reason})
        else:
            log.debug("nonce request refused: %s", reason, extra={"event": "nonce_refused", "reason": reason})
        await self._send_text(ws, nonce_refused(req, error))

    def _refused(self, reason: str) -> None:
        """Count a refused request or message against the flood limit.

        Raises:
            LinkFlooded: more than FLOOD_FACTOR x the nonce budget per phone within one probe interval.
        """
        self._metrics.nonce_refusals.inc(reason=reason)
        now = time.monotonic()
        if now - self._window_start >= self._probe_interval_s:
            self._window_start, self._window_refusals = now, 0
        self._window_refusals += 1
        limit = FLOOD_FACTOR * NONCES_PER_PROBE_INTERVAL * max(1, len(self._fleet.phones))
        if self._window_refusals > limit:
            log.warning("a validator floods its probe link, closing it", extra={"event": "probe_link_flooded",
                                                                               "link": self.name})
            raise LinkFlooded(f"more than {limit} refused messages within one probe interval")

    async def _sign(self, req: SignNonce) -> None:
        answer = await self._fleet.sign_nonce(req, self._nonce_timeout_s)
        self._metrics.nonces.inc(link="probe", ok=str(answer.error is None).lower())
        await self.send(answer)


class ProbeManager:
    """Keeps one probe link per known validator, refreshing the set from the metagraph."""

    def __init__(self, chain: ChainAdapter, *, netuid: int, signer: KeyBundle, fleet: Fleet,
                 bundles: Callable[[], list[AttestationBundle]], host_version: str, boot_ms: int,
                 static: Mapping[str, str] | None = None, discover: bool = True, refresh_s: float = 60.0,
                 nonce_timeout_s: float = 5.0, probe_interval_s: float = 1.0,
                 backoff_factory: Callable[[], Backoff] | None = None, metrics: MinerMetrics | None = None,
                 plaintext_bundles: bool = True) -> None:
        self._chain = chain
        self._netuid = netuid
        self._signer = signer
        self._hotkey = signer.hotkey_ss58
        self._fleet = fleet
        self._bundles = bundles
        self._host_version = host_version
        self._boot_ms = boot_ms
        self._static = {hk: ValidatorTarget(hk, probe_url(url)) for hk, url in (static or {}).items()}
        self._discover = discover
        self._refresh_s = refresh_s
        self._nonce_timeout_s = nonce_timeout_s
        self._probe_interval_s = probe_interval_s
        self._backoff_factory = backoff_factory or Backoff
        self._metrics = metrics or MinerMetrics()
        self._plaintext_bundles = plaintext_bundles
        self._links: dict[str, tuple[ProbeLink, asyncio.Task[None]]] = {}

    @property
    def links(self) -> list[ProbeLink]:
        return [link for link, _ in self._links.values()]

    def statuses(self) -> list[LinkStatus]:
        return [link.status() for link in self.links]

    async def broadcast(self, model: WireModel) -> None:
        """Send a message on every connected probe link (a bundle only on links that carry bundles)."""
        links = [link for link in self.links if link.carries_bundles or not isinstance(model, BundlePush)]
        await asyncio.gather(*(link.send(model) for link in links))

    async def run(self) -> None:
        """Refresh the validator set forever (cancel to stop; all links are closed)."""
        try:
            while True:
                await self.refresh()
                await asyncio.sleep(self._refresh_s)
        finally:
            await self.close()

    async def refresh(self) -> None:
        """Reconcile running links with the current validator set."""
        targets = dict(self._static)
        if self._discover:
            try:
                meta = await self._chain.metagraph(self._netuid)
            except ChainError as exc:
                log.warning("metagraph unavailable (%s), keeping the current probe links", type(exc).__name__)
                return
            targets = {**validators_from_metagraph(meta, own_hotkey=self._hotkey), **targets}
        for hotkey in list(self._links):
            link, _ = self._links[hotkey]
            target = targets.get(hotkey)
            if target is None or target.url != link.target.url:
                await self._stop(hotkey)
        for hotkey, target in targets.items():
            if hotkey not in self._links:
                self._start(target)

    def _start(self, target: ValidatorTarget) -> None:
        link = ProbeLink(target, signer=self._signer, fleet=self._fleet, bundles=self._bundles,
                         host_version=self._host_version, boot_ms=self._boot_ms,
                         nonce_timeout_s=self._nonce_timeout_s, probe_interval_s=self._probe_interval_s,
                         backoff=self._backoff_factory(), metrics=self._metrics,
                         plaintext_bundles=self._plaintext_bundles)
        task = asyncio.create_task(link.run(), name=link.name)
        self._links[target.hotkey] = (link, task)
        log.info("probe link added", extra={"event": "probe_link_added", "validator": target.hotkey})

    async def _stop(self, hotkey: str) -> None:
        link, task = self._links.pop(hotkey)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        self._metrics.link_up.remove(link=link.name)
        log.info("probe link removed", extra={"event": "probe_link_removed", "validator": hotkey})

    async def close(self) -> None:
        for hotkey in list(self._links):
            await self._stop(hotkey)
