"""Liveness probes (D6, D8, docs/ARCHITECTURE.md §10.7).

Every ``probe_interval`` each device with a verified bundle for the current or previous attestation period gets
a fresh random nonce that its ``K_id`` must sign over :func:`spare.protocol.attest.nonce_preimage`. Paths, in
order, until one answers:

1. the miner's probe link to this validator (``SignNonce`` / ``NonceSigned``), only the link of the hotkey whose
   verified bundle is being tested and only if that link proved the phone (a squatter never receives the nonce);
2. the gateway relay ``POST /v1/relay/nonce`` (btauth, validator permit);
3. the miner's optional public endpoint from its on-chain axon (btauth, receiver = miner hotkey,
   :data:`~spare.protocol.hub.PUBLIC_NONCE_PATH`).

Outcome: ``OK`` (a valid signature), ``BAD_SIG`` (an answer that does not verify), ``TIMEOUT`` (a path reached the
host or phone but no signature came back in time, or the phone answered without signing: ``NonceSigned`` without a
signature on the link, a link the host closed or replaced while the nonce was pending, ``DEVICE_REFUSED`` or
``ACTION_TIMEOUT`` from the relay, a public endpoint that answers too slowly or with more than a nonce answer),
``UNKNOWN`` (no path was reachable at all, e.g. the relay's ``DEVICE_LOST``: never counted, so a gateway outage costs
miners nothing). The relay waits :func:`relay_wait_s` for the phone before it answers ``ACTION_TIMEOUT``, and answers
it at once when the host's hub socket goes away with the nonce pending (``DEVICE_LOST`` only for a host that was not
connected when asked, or a gateway that is shutting down); the validator waits :data:`RELAY_MARGIN_S` longer, so a
host that is connected to the gateway but stays silent, or drops its socket on the nonce, is a ``TIMEOUT`` and only a
relay that does not answer at all leaves the probe unreachable. Each probe is stored with its
ledger period; at scoring time it counts only if the gateway's verified available set of that period shows the
device admitted for some of it.

Every path has a deadline of its own (the public endpoint :func:`public_wait_s`, read as a stream of at most
:data:`MAX_PUBLIC_ANSWER_BYTES`), and a whole probe is cut off after :func:`probe_deadline_s`, so no endpoint a miner
controls can hold a probe round or make the prober buffer a large answer.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import Enum, StrEnum

import httpx
from pydantic import ValidationError

from ..attestation.bundle import verify_nonce_signature
from ..chain.keys import KeyBundle
from ..net.btauth import BtAuth
from ..obs import METRICS
from ..protocol.attest import NonceRequest, NonceResponse
from ..protocol.common import b64d, new_nonce_hex
from ..protocol.hub import PUBLIC_NONCE_PATH
from ..protocol.renter import ErrorCode
from ..protocol.status import ProbeOutcome
from .chainwatch import MetagraphCache
from .gateway_client import GatewayClient, GatewayRequestError, GatewayUnavailable
from .probe_server import ProbeHub
from .store import ProbeRow, ValidatorStore, VerdictRow

logger = logging.getLogger(__name__)

DEFAULT_CONCURRENCY = 32
RELAY_MIN_WAIT_S = 1.0  # the relay waits two probe timeouts for the phone, at least this long (gateway/relay.py)
RELAY_MARGIN_S = 2.0  # the validator waits this much longer for the relay's answer
# Relay answers that mean the phone was reached but gave no signature: a failed probe, like an unsigned answer on the
# probe link (ACTION_TIMEOUT also when the host dropped its hub socket on the nonce). DEVICE_LOST (the host was not on
# the gateway hub when asked) stays unreachable.
RELAY_FAILED_PROBE = frozenset({ErrorCode.ACTION_TIMEOUT, ErrorCode.DEVICE_REFUSED})
MAX_PUBLIC_ANSWER_BYTES = 4096  # a nonce answer is a few hundred bytes: the prober never reads more of a public one
DEADLINE_MARGIN_S = 3.0  # what a whole probe may take beyond the deadlines of its paths
PROBES = METRICS.counter("spare_validator_probes_total", "Liveness probes by outcome and path.", ("outcome", "path"))


class ProbePath(StrEnum):
    LINK = "link"
    RELAY = "relay"
    PUBLIC = "public"
    NONE = "none"


class _Reach(Enum):
    UNREACHABLE = "unreachable"  # this path could not reach the host at all
    TIMEOUT = "timeout"  # the host or phone was reached but no signature came back


@dataclass(frozen=True)
class ProbeTarget:
    """A device to probe: its public pseudonym, miner and verified identity key."""

    device_pub: str
    miner_hotkey: str
    identity_spki: bytes


async def active_devices(store: ValidatorStore, current_attest_period: int) -> dict[str, VerdictRow]:
    """Devices with a verified, unrevoked bundle for the current or previous attestation period (latest wins)."""
    active: dict[str, VerdictRow] = {}
    for row in await store.verdicts(min_period=max(0, current_attest_period - 1), max_period=current_attest_period):
        if row.ok and not row.revoked and row.identity_spki is not None:
            previous = active.get(row.device_pub)
            if previous is None or row.attest_period >= previous.attest_period:
                active[row.device_pub] = row
    return active


def wall_clock_ms() -> int:
    return int(time.time() * 1000)


def relay_wait_s(probe_timeout_s: float) -> float:
    """How long the gateway relay waits for a phone's nonce answer before it answers ``ACTION_TIMEOUT``."""
    return max(RELAY_MIN_WAIT_S, 2 * probe_timeout_s)


def public_wait_s(probe_timeout_s: float) -> float:
    """How long the public path may take: the connection (one slower than the probe timeout leaves the path
    unreachable), then the answer."""
    return 2 * probe_timeout_s


def probe_deadline_s(probe_timeout_s: float) -> float:
    """The most one probe may take: the deadlines of the link, the relay and the public path, and a margin."""
    return (probe_timeout_s + relay_wait_s(probe_timeout_s) + RELAY_MARGIN_S + public_wait_s(probe_timeout_s)
            + DEADLINE_MARGIN_S)


def ledger_period(period_ms: int, at_ms: int | None = None) -> int:
    """The ledger period of a wall-clock moment (validators probe in gateway-clock periods)."""
    return (wall_clock_ms() if at_ms is None else at_ms) // period_ms


class Prober:
    """Sends liveness nonces and records the outcomes."""

    def __init__(self, store: ValidatorStore, hub: ProbeHub, gateway: GatewayClient | None,
                 metagraph: MetagraphCache, *, signer: KeyBundle, timeout_s: float, period_ms: int,
                 current_attest_period: Callable[[], Awaitable[int]],
                 public_transport: httpx.AsyncBaseTransport | None = None,
                 concurrency: int = DEFAULT_CONCURRENCY, clock_ms: Callable[[], int] | None = None) -> None:
        self._store = store
        self._hub = hub
        self._gateway = gateway
        self._metagraph = metagraph
        self._signer = signer
        self._validator_hotkey = signer.hotkey_ss58
        self._timeout_s = timeout_s
        self._period_ms = period_ms
        self._current_attest_period = current_attest_period
        self._public = httpx.AsyncClient(transport=public_transport, timeout=timeout_s, follow_redirects=False)
        self._semaphore = asyncio.Semaphore(max(1, concurrency))
        self._clock_ms = clock_ms or wall_clock_ms
        self._progress_s: float | None = None  # monotonic: the end of the last round (the start of the first before)

    async def aclose(self) -> None:
        await self._public.aclose()

    async def targets(self) -> list[ProbeTarget]:
        current = await self._current_attest_period()
        rows = await active_devices(self._store, current)
        return [ProbeTarget(pub, row.miner_hotkey, row.identity_spki) for pub, row in sorted(rows.items())
                if row.identity_spki is not None]

    def round_age_s(self) -> float:
        """Seconds since the last probe round ended (since the first one began, before any ended; 0 before that):
        readiness reports a probe loop that stopped making rounds."""
        return 0.0 if self._progress_s is None else time.monotonic() - self._progress_s

    async def probe_all(self) -> list[ProbeRow]:
        """Probe every target once, concurrently (bounded). A probe that takes longer than :func:`probe_deadline_s`
        or fails is logged and dropped, so no target holds or ends the round."""
        if self._progress_s is None:
            self._progress_s = time.monotonic()
        targets = await self.targets()
        results: list[ProbeRow] = []
        deadline_s = probe_deadline_s(self._timeout_s)

        async def one(target: ProbeTarget) -> None:
            extra = {"device_pub": target.device_pub, "miner_hotkey": target.miner_hotkey}
            async with self._semaphore:
                try:
                    async with asyncio.timeout(deadline_s):
                        results.append(await self.probe(target))
                except TimeoutError:
                    logger.error("probe did not end within %.1f s", deadline_s, extra={**extra, "event": "probe_stuck"})
                except Exception:
                    logger.exception("probe failed", extra={**extra, "event": "probe_failed"})

        async with asyncio.TaskGroup() as group:
            for target in targets:
                group.create_task(one(target))
        self._progress_s = time.monotonic()
        return results

    async def probe(self, target: ProbeTarget) -> ProbeRow:
        """Probe one device through the first path that answers, store and return the result."""
        nonce = new_nonce_hex()
        sent_ms = self._clock_ms()
        outcome, path = ProbeOutcome.UNKNOWN, ProbePath.NONE
        attempts: tuple[tuple[ProbePath, Callable[[ProbeTarget, str], Awaitable[bytes | _Reach]]], ...] = (
            (ProbePath.LINK, self._via_link), (ProbePath.RELAY, self._via_relay), (ProbePath.PUBLIC, self._via_public))
        for candidate, attempt in attempts:
            answer = await attempt(target, nonce)
            if answer is _Reach.UNREACHABLE:
                continue
            if answer is _Reach.TIMEOUT:
                outcome, path = ProbeOutcome.TIMEOUT, candidate
                continue
            ok = verify_nonce_signature(target.identity_spki, nonce, self._validator_hotkey, target.device_pub,
                                        answer)
            outcome, path = (ProbeOutcome.OK if ok else ProbeOutcome.BAD_SIG), candidate
            break
        row = ProbeRow(nonce=nonce, device_pub=target.device_pub, miner_hotkey=target.miner_hotkey,
                       outcome=outcome.value, path=path.value, period=ledger_period(self._period_ms, sent_ms),
                       sent_ms=sent_ms)
        await self._store.put_probe(row)
        PROBES.inc(outcome=outcome.value, path=path.value)
        if outcome is not ProbeOutcome.OK:
            logger.info("probe %s via %s", outcome.value, path.value, extra={
                "event": "probe", "device_pub": target.device_pub, "miner_hotkey": target.miner_hotkey,
                "reason": outcome.value})
        return row

    # ------------------------------------------------------------------ paths

    async def _via_link(self, target: ProbeTarget, nonce: str) -> bytes | _Reach:
        try:
            answer = await self._hub.sign_nonce(target.device_pub, nonce, self._timeout_s,
                                                miner_hotkey=target.miner_hotkey)
        except TimeoutError:
            return _Reach.TIMEOUT
        if answer is None:
            return _Reach.UNREACHABLE
        return answer.signature if answer.signature is not None else _Reach.TIMEOUT

    async def _via_relay(self, target: ProbeTarget, nonce: str) -> bytes | _Reach:
        if self._gateway is None:
            return _Reach.UNREACHABLE
        request = NonceRequest(device_pub=target.device_pub, nonce=nonce, validator_hotkey=self._validator_hotkey)
        deadline_s = relay_wait_s(self._timeout_s) + RELAY_MARGIN_S  # the relay's own answer always comes first
        try:
            async with asyncio.timeout(deadline_s):
                response = await self._gateway.relay_nonce(request, timeout_s=deadline_s)
        except TimeoutError:
            return _Reach.UNREACHABLE
        except GatewayUnavailable as exc:  # DEVICE_REFUSED and ACTION_TIMEOUT: the phone failed the probe
            return _Reach.TIMEOUT if exc.code in RELAY_FAILED_PROBE else _Reach.UNREACHABLE
        except GatewayRequestError:
            return _Reach.UNREACHABLE  # DEVICE_LOST: the host was not on the gateway hub either
        except Exception as exc:  # a malformed relay answer is the gateway's fault, never the miner's
            logger.info("relay nonce failed: %s", type(exc).__name__, extra={"device_pub": target.device_pub})
            return _Reach.UNREACHABLE
        return _signature(response, target, nonce)

    async def _via_public(self, target: ProbeTarget, nonce: str) -> bytes | _Reach:
        view = self._metagraph.view
        neuron = view.by_hotkey(target.miner_hotkey) if view is not None else None
        if neuron is None or not neuron.axon:
            return _Reach.UNREACHABLE
        request = NonceRequest(device_pub=target.device_pub, nonce=nonce, validator_hotkey=self._validator_hotkey)
        url = f"http://{neuron.axon}{PUBLIC_NONCE_PATH}"
        try:
            async with asyncio.timeout(public_wait_s(self._timeout_s)):
                async with self._public.stream("POST", url, json=request.model_dump(mode="json"),
                                               headers={"Accept-Encoding": "identity"},
                                               auth=BtAuth(self._signer, target.miner_hotkey)) as response:
                    if response.status_code in (404, 409, 410):
                        return _Reach.TIMEOUT if response.status_code == 410 else _Reach.UNREACHABLE
                    if response.status_code != 200:
                        return _Reach.TIMEOUT
                    body = await _capped_body(response, MAX_PUBLIC_ANSWER_BYTES)
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.UnsupportedProtocol, httpx.InvalidURL):
            return _Reach.UNREACHABLE
        except (httpx.HTTPError, TimeoutError):  # reached, but no complete answer in time
            return _Reach.TIMEOUT
        if body is None:
            return _Reach.TIMEOUT
        try:
            answer = NonceResponse.model_validate_json(body)
        except ValidationError:
            return _Reach.TIMEOUT
        return _signature(answer, target, nonce)


async def _capped_body(response: httpx.Response, limit: int) -> bytes | None:
    """The body of a streamed response, read up to ``limit`` bytes; None if it is longer, says so, or is encoded (the
    prober asks for no encoding, so a small body cannot unpack into a large one)."""
    length = response.headers.get("content-length", "0")
    if response.headers.get("content-encoding", "identity") != "identity" or not length.isdigit() \
            or int(length) > limit:
        return None
    body = bytearray()
    async for chunk in response.aiter_raw():
        body += chunk
        if len(body) > limit:
            return None
    return bytes(body)


def _signature(response: NonceResponse, target: ProbeTarget, nonce: str) -> bytes | _Reach:
    """The signature bytes of a nonce answer about this probe (an answer about anything else is no answer)."""
    if response.device_pub != target.device_pub or response.nonce != nonce:
        return _Reach.TIMEOUT
    try:
        return b64d(response.signature)
    except ValueError:
        return b"\x00"  # undecodable: verifies as BAD_SIG
