"""Hidden test jobs (docs/ARCHITECTURE.md §10.2, D7): the validator rents phones as an ordinary renter.

The validator is just another account on the gateway's REST API (its API key comes from
``ValidatorConfig.renter_api_key_file``; on dev networks an account is created and topped up with fake credit
automatically). At ``hidden_job_interval_s`` per device, with jitter, it picks a device uniformly from the
gateway's current available offers that it has verified itself, and runs a seeded script:

1. rent that exact ``device_pub`` for at most 3 minutes and wait until the lease is active;
2. take a screenshot: the JPEG must decode and its aspect must match the phone's screen;
3. open the check page ``check_url(challenge_base_url, token)`` and poll ``list_elements`` until every text of
   :func:`spare.protocol.jobs.check_page_texts` appears (attested model and Android release, announced screen);
4. press HOME, tap a seeded point, release the lease and keep the ``LeaseClosed`` document.

Failures the miner answers for: ``LeaseFailed``/provisioning failures, failed or timed-out actions, a wrong
screen, and leases ending ``DEVICE_LOST`` or ``HOST_ERROR``. Failures on the validator's or gateway's side
(unreachable gateway, no funds) abort the job without counting it. The ``LeaseClosed`` JSON, the seed and the
outcome are stored; :mod:`.ledger_check` later compares the job's own leaf with the published one byte for byte.
"""

from __future__ import annotations

import asyncio
import base64
import io
import logging
import os
import random
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path

from PIL import Image, UnidentifiedImageError

from ..obs import METRICS
from ..protocol.devices import DeviceSpec, DeviceStatus, ScreenInfo
from ..protocol.jobs import check_page_texts, check_url
from ..protocol.leases import (
    Action,
    ActionResult,
    Button,
    EndReason,
    Lease,
    LeaseCreate,
    LeaseStatus,
    ListElementsAction,
    OpenUrlAction,
    PressButtonAction,
    TapAction,
)
from ..protocol.ledger import Rail
from ..protocol.renter import ErrorCode, LeaseClosed, TopupCreate
from .gateway_client import GatewayClient, GatewayError, GatewayProtocolError, GatewayRequestError, GatewayUnavailable
from .loops import sleep_or_stop
from .probes import active_devices, wall_clock_ms
from .store import HiddenJobRow, JobOutcome, LeafStatus, ValidatorStore, VerdictRow

logger = logging.getLogger(__name__)

JOB_MAX_MINUTES = 3
ASPECT_TOLERANCE = 0.02
POLL_S = 0.2
FAILING_END_REASONS = frozenset({EndReason.DEVICE_LOST, EndReason.HOST_ERROR, EndReason.PROVISIONING_FAILED})
JOBS = METRICS.counter("spare_validator_hidden_jobs_total", "Hidden jobs by outcome.", ("outcome",))


class JobFailed(Exception):
    """The phone or its miner failed the job (counts against reliability)."""


class JobAborted(Exception):
    """The job could not run for reasons on the validator's or gateway's side (not counted)."""


@dataclass(frozen=True)
class HiddenJobSettings:
    """Timing and economics of hidden jobs."""

    challenge_base_url: str
    interval_s: float
    action_timeout_s: float
    dev_network: bool
    topup_uusd: int = 20_000_000
    min_balance_uusd: int = 1_000_000


@dataclass(frozen=True)
class _Expected:
    model: str
    android_release: str
    screen: ScreenInfo


def load_or_create_key_file(path: Path) -> str | None:
    """The API key stored in ``path``, or None if there is none."""
    try:
        text = path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return None
    return text or None


def save_key_file(path: Path, api_key: str) -> None:
    """Write the API key with mode 0600 (never logged)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(api_key + "\n")


class HiddenJobRunner:
    """Schedules and runs hidden jobs as a renter of the gateway."""

    def __init__(self, store: ValidatorStore, gateway: GatewayClient, *, settings: HiddenJobSettings,
                 api_key_file: Path | None, current_attest_period: Callable[[], Awaitable[int]],
                 excluded_hotkeys: Callable[[], frozenset[str]] = frozenset, rng: random.Random | None = None,
                 clock_ms: Callable[[], int] | None = None) -> None:
        self._store = store
        self._gateway = gateway
        self._settings = settings
        self._key_file = api_key_file
        self._current_attest_period = current_attest_period
        self._excluded = excluded_hotkeys
        self._rng = rng or random.SystemRandom()
        self._available_count = 0
        self._clock_ms = clock_ms or wall_clock_ms

    # ------------------------------------------------------------------ account

    async def ensure_account(self) -> bool:
        """Make sure the gateway client has an API key (and, on dev networks, fake credit)."""
        if not self._gateway.has_api_key:
            key = load_or_create_key_file(self._key_file) if self._key_file else None
            if key is None and self._settings.dev_network:
                key = (await self._gateway.create_account()).api_key
                if self._key_file is not None:
                    save_key_file(self._key_file, key)
                logger.info("created the validator's renter account", extra={"event": "renter_account_created"})
            if key is None:
                logger.error("no renter API key: hidden jobs are disabled", extra={"event": "hidden_jobs_disabled"})
                return False
            self._gateway.set_api_key(key)
        if self._settings.dev_network:
            balance = await self._gateway.balance()
            if balance.available_uusd < self._settings.min_balance_uusd:
                await self._gateway.topup(TopupCreate(rail=Rail.FAKE, amount_uusd=self._settings.topup_uusd))
        return True

    # ------------------------------------------------------------------ targets

    async def candidates(self) -> list[tuple[str, VerdictRow]]:
        """Devices offered as available by the gateway that this validator verified itself."""
        offers = await self._gateway.devices()
        verified = await active_devices(self._store, await self._current_attest_period())
        excluded = self._excluded()
        out = [(o.device_pub, verified[o.device_pub]) for o in offers
               if o.status is DeviceStatus.AVAILABLE and o.device_pub in verified
               and verified[o.device_pub].miner_hotkey not in excluded]
        self._available_count = len(out)
        return sorted(out)

    def next_delay_s(self) -> float:
        """Time to the next job: one job per device per interval, jittered ×[0.5, 1.5)."""
        base = self._settings.interval_s / max(1, self._available_count)
        return base * (0.5 + self._rng.random())

    async def run_random(self) -> HiddenJobRow | None:
        """Run one job on a device drawn uniformly from the current candidates (None: nothing to test)."""
        candidates = await self.candidates()
        if not candidates:
            return None
        device_pub, verdict = candidates[self._rng.randrange(len(candidates))]
        return await self.run_job(device_pub, verdict)

    # ------------------------------------------------------------------ one job

    async def run_job(self, device_pub: str, verdict: VerdictRow, *, seed: str | None = None) -> HiddenJobRow | None:
        """Run one hidden job on ``device_pub`` and store it. None if the lease could not even be created for
        reasons that are not the miner's (device busy, no funds, gateway down)."""
        seed = seed or secrets.token_hex(16)
        try:
            expected = await self._expected(device_pub, verdict)
        except JobAborted as exc:
            logger.info("hidden job not started: %s", exc, extra={"device_pub": device_pub})
            return None
        started_ms = self._clock_ms()
        try:
            lease = await self._gateway.create_lease(LeaseCreate(device_pub=device_pub, max_minutes=JOB_MAX_MINUTES))
        except GatewayError as exc:
            logger.info("hidden job not started: %s", exc, extra={"event": "hidden_job_skipped",
                                                                   "device_pub": device_pub})
            return None
        outcome, reason, closed = JobOutcome.PASSED, "ok", None
        try:
            closed = await self._script(lease, random.Random(seed), expected)  # noqa: S311 (reproducible script)
        except JobFailed as exc:
            outcome, reason = JobOutcome.FAILED, str(exc)[:300]
        except JobAborted as exc:
            outcome, reason = JobOutcome.ABORTED, str(exc)[:300]
        finally:
            if closed is None:
                closed = await self._close_quietly(lease.lease_id)
        if closed is not None and closed.lease.end_reason in FAILING_END_REASONS:
            outcome, reason = JobOutcome.FAILED, f"lease ended {closed.lease.end_reason.value}"
        return await self._record(lease, verdict, seed, outcome, reason, closed, started_ms)

    async def _expected(self, device_pub: str, verdict: VerdictRow) -> _Expected:
        spec_json = await self._store.device_spec_json(device_pub, verdict.miner_hotkey)
        spec = DeviceSpec.model_validate_json(spec_json) if spec_json else None
        if spec is None or verdict.model is None or verdict.android_release is None:
            raise JobAborted("device facts unknown")
        return _Expected(model=verdict.model, android_release=verdict.android_release, screen=spec.screen)

    async def _record(self, lease: Lease, verdict: VerdictRow, seed: str, outcome: JobOutcome, reason: str,
                      closed: LeaseClosed | None, started_ms: int) -> HiddenJobRow:
        leaf = closed.leaf if closed is not None else None
        row = HiddenJobRow(
            lease_id=lease.lease_id, device_pub=lease.device_pub, device_id=verdict.device_id or "",
            miner_hotkey=verdict.miner_hotkey, seed=seed, outcome=outcome, reason=reason,
            lease_closed=closed.model_dump_json() if closed is not None else None,
            leaf_period=leaf.period if leaf is not None else None,
            leaf_status=LeafStatus.PENDING if leaf is not None else LeafStatus.NONE,
            started_ms=started_ms, ended_ms=self._clock_ms())
        await self._store.put_hidden_job(row)
        JOBS.inc(outcome=outcome.value)
        logger.info("hidden job %s", outcome.value, extra={"event": "hidden_job", "lease_id": lease.lease_id,
                                                           "device_pub": lease.device_pub, "reason": reason,
                                                           "miner_hotkey": verdict.miner_hotkey})
        return row

    async def _close_quietly(self, lease_id: str) -> LeaseClosed | None:
        try:
            return await self._gateway.release(lease_id)
        except GatewayError:
            pass
        try:
            state = await self._gateway.get_lease(lease_id)
        except GatewayError as exc:
            logger.warning("could not close hidden-job lease: %s", exc, extra={"lease_id": lease_id})
            return None
        return state if isinstance(state, LeaseClosed) else None

    # ------------------------------------------------------------------ the script

    async def _script(self, lease: Lease, rng: random.Random, expected: _Expected) -> LeaseClosed:
        token = base64.urlsafe_b64encode(rng.randbytes(12)).decode("ascii")
        deadline_s = 4 * self._settings.action_timeout_s
        await self._wait_active(lease.lease_id, deadline_s)
        await self._check_screenshot(lease.lease_id, expected.screen)
        url = check_url(self._settings.challenge_base_url, token)
        await self._act(lease.lease_id, OpenUrlAction(url=url))
        texts = check_page_texts(token, model=expected.model, android_release=expected.android_release,
                                 width=expected.screen.width, height=expected.screen.height)
        await self._await_texts(lease.lease_id, texts, deadline_s)
        await self._act(lease.lease_id, PressButtonAction(button=Button.HOME))
        x = rng.randrange(expected.screen.width // 4, 3 * expected.screen.width // 4)
        y = rng.randrange(expected.screen.height // 4, 3 * expected.screen.height // 4)
        await self._act(lease.lease_id, TapAction(x=x, y=y))
        try:
            return await self._gateway.release(lease.lease_id)
        except GatewayRequestError as exc:
            raise await self._explain(lease.lease_id, exc) from None
        except (GatewayUnavailable, GatewayProtocolError) as exc:
            raise JobAborted(f"release: {exc}") from None

    async def _wait_active(self, lease_id: str, deadline_s: float) -> None:
        try:
            async with asyncio.timeout(deadline_s):
                while True:
                    state = await self._gateway.get_lease(lease_id)
                    if isinstance(state, LeaseClosed):
                        raise JobFailed(f"lease failed: {state.lease.end_reason}")
                    if state.status is LeaseStatus.ACTIVE:
                        return
                    if state.status in (LeaseStatus.FAILED, LeaseStatus.ENDED):
                        raise JobFailed(f"lease failed: {state.end_reason}")
                    await asyncio.sleep(POLL_S)
        except TimeoutError:
            raise JobFailed("lease never became active") from None
        except (GatewayUnavailable, GatewayProtocolError, GatewayRequestError) as exc:
            raise JobAborted(f"lease status: {exc}") from None

    async def _check_screenshot(self, lease_id: str, screen: ScreenInfo) -> None:
        try:
            data = await self._gateway.screenshot(lease_id)
        except GatewayRequestError as exc:
            raise await self._explain(lease_id, exc) from None
        except GatewayProtocolError as exc:
            raise JobFailed(f"screenshot: {exc}") from None
        except GatewayUnavailable as exc:
            raise _unavailable("screenshot", exc) from None
        width, height = await asyncio.to_thread(_jpeg_size, data)
        expected = screen.width / screen.height
        if abs(width / height - expected) > ASPECT_TOLERANCE * expected:
            raise JobFailed(f"screenshot aspect {width}x{height} does not match {screen.width}x{screen.height}")

    async def _act(self, lease_id: str, action: Action) -> ActionResult:
        try:
            result = await self._gateway.action(lease_id, action)
        except GatewayRequestError as exc:
            raise await self._explain(lease_id, exc) from None
        except GatewayUnavailable as exc:
            raise _unavailable(action.action.value, exc) from None
        except GatewayProtocolError as exc:
            raise JobAborted(f"{action.action.value}: {exc}") from None
        if not result.ok:
            code = result.error_code.value if result.error_code else "error"
            raise JobFailed(f"{action.action.value} failed: {code}")
        return result

    async def _await_texts(self, lease_id: str, texts: tuple[str, ...], deadline_s: float) -> None:
        loop = asyncio.get_running_loop()
        end = loop.time() + deadline_s
        missing: set[str] = set(texts)
        while loop.time() < end:
            result = await self._act(lease_id, ListElementsAction())
            seen = {element.text for element in result.elements or ()}
            missing = set(texts) - seen
            if not missing:
                return
            await asyncio.sleep(POLL_S)
        raise JobFailed(f"check page incomplete: {len(missing)} of {len(texts)} texts missing")

    async def _explain(self, lease_id: str, exc: GatewayRequestError) -> Exception:
        """Map a renter-API error during a job to a miner failure or an abort."""
        if exc.code in (ErrorCode.DEVICE_LOST, ErrorCode.LEASE_NOT_ACTIVE, ErrorCode.LEASE_NOT_FOUND):
            return JobFailed(f"lease lost: {exc.code.value}")
        if exc.code in (ErrorCode.INVALID_REQUEST,):
            return JobAborted(f"gateway refused the request: {exc}")
        return JobAborted(str(exc))

    # ------------------------------------------------------------------ loop

    async def run(self, stop: asyncio.Event) -> None:
        """Run jobs until ``stop``: one device at a time, spaced by :meth:`next_delay_s`."""
        while not stop.is_set():
            try:
                if await self.ensure_account():
                    await self.run_random()
            except asyncio.CancelledError:
                raise
            except GatewayError as exc:
                logger.info("hidden jobs paused: %s", exc, extra={"event": "hidden_jobs_paused"})
            except Exception:
                logger.exception("hidden job crashed", extra={"event": "hidden_job_crashed"})
            if await sleep_or_stop(stop, self.next_delay_s()):
                return


def _unavailable(step: str, exc: GatewayUnavailable) -> Exception:
    if exc.code is ErrorCode.ACTION_TIMEOUT:
        return JobFailed(f"{step} timed out on the phone")
    if exc.code is ErrorCode.DEVICE_LOST:
        return JobFailed(f"{step}: device lost")
    return JobAborted(f"{step}: {exc}")


def _jpeg_size(data: bytes) -> tuple[int, int]:
    try:
        with Image.open(io.BytesIO(data)) as image:
            if image.format != "JPEG":
                raise JobFailed(f"screenshot is {image.format}, not JPEG")
            image.load()
            return image.size
    except (UnidentifiedImageError, OSError) as exc:
        raise JobFailed(f"screenshot does not decode: {type(exc).__name__}") from None
