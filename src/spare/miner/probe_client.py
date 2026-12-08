"""Probe links to validators (``WS /v1/probe``, docs/ARCHITECTURE.md D8).

Bundles and nonce answers reach every validator directly, so the gateway cannot withhold a miner's proofs.
:class:`ProbeManager` discovers validators on the metagraph (validator permit and a served axon) plus an optional
static list, and keeps one :class:`ProbeLink` per validator: btauth upgrade bound to that validator's hotkey, the
validator's ``ProbeWelcome`` (its hotkey must match and its signature over this connection's btauth nonce must
verify, :func:`~spare.protocol.hub.probe_welcome_preimage`), then ``Hello`` with the enrolled phones, the current
bundles, and ``SignNonce`` -> ``NonceSigned`` and ``Ping`` -> ``Pong`` until the socket drops; reconnects with
backoff. Axons have no TLS: a ``ws://`` link gets bundles only with ``MinerConfig.plaintext_bundles``.

A validator may only ask for nonce signatures bound to its own hotkey on its link, within its nonce budget
(:meth:`~spare.miner.fleet.Fleet.answer_nonce`).
"""

from __future__ import annotations

import asyncio
import logging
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
    PROBE_PATH,
    BundlePush,
    Hello,
    NonceSigned,
    Ping,
    Pong,
    ProbeWelcome,
    SignNonce,
    ValidatorMessage,
    probe_welcome_preimage,
)
from .clock import wall_ms
from .fleet import Fleet
from .link import Backoff, LinkError, LinkStatus, TaskSet, WsLink
from .metrics import MinerMetrics

log = logging.getLogger(__name__)

_VALIDATOR_MESSAGE: TypeAdapter[ValidatorMessage] = TypeAdapter(ValidatorMessage)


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
                 nonce_timeout_s: float = 5.0, backoff: Backoff | None = None,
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
        self._metrics = metrics or MinerMetrics()
        self._handlers = TaskSet(self.name)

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
                log.warning("bad message from a validator", extra={"event": "probe_bad_message", "link": self.name})
                continue
            if isinstance(msg, Ping):
                await self._send_text(ws, Pong(t_ms=wall_ms(), echo_t_ms=msg.t_ms))
            elif isinstance(msg, SignNonce):
                self._handlers.spawn(self._sign(msg), name=f"nonce-{msg.req_id}")
        raise LinkError("the validator closed the probe link")

    async def _sign(self, req: SignNonce) -> None:
        if req.validator_hotkey != self.target.hotkey:
            answer = NonceSigned(req_id=req.req_id, device_pub=req.device_pub, nonce=req.nonce,
                                 error="validator_hotkey must be the link's own hotkey")
        else:
            answer = await self._fleet.answer_nonce(req, self._nonce_timeout_s)
        self._metrics.nonces.inc(link="probe", ok=str(answer.error is None).lower())
        await self.send(answer)


class ProbeManager:
    """Keeps one probe link per known validator, refreshing the set from the metagraph."""

    def __init__(self, chain: ChainAdapter, *, netuid: int, signer: KeyBundle, fleet: Fleet,
                 bundles: Callable[[], list[AttestationBundle]], host_version: str, boot_ms: int,
                 static: Mapping[str, str] | None = None, discover: bool = True, refresh_s: float = 60.0,
                 nonce_timeout_s: float = 5.0, backoff_factory: Callable[[], Backoff] | None = None,
                 metrics: MinerMetrics | None = None, plaintext_bundles: bool = True) -> None:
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
                         nonce_timeout_s=self._nonce_timeout_s, backoff=self._backoff_factory(),
                         metrics=self._metrics, plaintext_bundles=self._plaintext_bundles)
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
