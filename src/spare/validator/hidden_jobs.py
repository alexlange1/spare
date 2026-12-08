"""Hidden test jobs (docs/ARCHITECTURE.md §10.2, D7): the validator rents phones as an ordinary renter.

The validator is just another account on the gateway's REST API (its API key comes from
``ValidatorConfig.renter_api_key_file``; on dev networks an account is created and topped up with fake credit
automatically). At ``hidden_job_interval_s`` per device, with jitter, it picks a device uniformly from the gateway's
current available offers that it has verified itself and runs a job on it; up to :data:`MAX_CONCURRENT_JOBS` jobs
run at once, never two on one phone. A phone this validator only reaches through the gateway relay is tested too:
its screen comes from the gateway's offer when no announcement of it is stored.

A job is drawn from its seed (:func:`plan_job`), so jobs do not share one fingerprint: the lease asks for
``max_minutes`` from :data:`JOB_MINUTES` (renters default to 10), the job keeps the phone for a hold of 1 to 4
receipt intervals (60 to 240 s in prod, at most half the lease) spread over the pauses between its steps, and the
steps come in a random order:

* a screenshot: the JPEG must decode and its aspect must match the phone's screen;
* the check page (:mod:`.check_page`): open ``<challenge_base_url>/<token>`` and poll ``list_elements`` until every
  text of :func:`spare.protocol.jobs.check_page_texts` shows, including the code only this validator's page has;
* one to three taps and swipes at random places.

Then the lease is released and the ``LeaseClosed`` document kept; :mod:`.ledger_check` later compares the job's own
leaf with the published one byte for byte. A lease a job could not release (the gateway was away) is released again,
:data:`RELEASE_RETRY_S` doubling to :data:`RELEASE_RETRY_MAX_S`, until the gateway answers or the lease expires, so
it neither holds the phone nor bills the validator until its expiry.

A failure counts only when the miner is at fault (lead decision E.3): a lease that fails to start or ends
``DEVICE_LOST``, ``HOST_ERROR`` or ``PROVISIONING_FAILED``, an action the phone failed or the gateway answered
``ACTION_TIMEOUT`` for (the host is connected but silent), a wrong screenshot, or a check page that does not show.
Every request that waits for the phone waits longer than the gateway does (:class:`HiddenJobSettings`), so the
gateway's typed answer always comes first. A gateway that errs, does not answer or restarts aborts the job, which
is never counted, whatever end its lease gets later: the lease is checked during the pauses often enough
(:attr:`HiddenJobSettings.watch_s`) that an outage long enough to lose the phone's host is noticed. While the host
reconnects (the gateway answers ``LEASE_NOT_ACTIVE`` but the lease is still open) a step is retried. What a passed
job proves, and what it does not, is in :mod:`spare.protocol.jobs`.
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
from enum import Enum
from pathlib import Path

from PIL import Image, UnidentifiedImageError

from ..config import Settings
from ..obs import METRICS
from ..protocol.common import b64d
from ..protocol.devices import DeviceSpec, DeviceStatus, Offer, ScreenInfo
from ..protocol.jobs import check_url
from ..protocol.leases import (
    ACTION_TIMEOUT_MS,
    Action,
    ActionResult,
    ActionType,
    EndReason,
    Lease,
    LeaseCreate,
    LeaseStatus,
    ListElementsAction,
    OpenUrlAction,
    ScreenshotAction,
    SwipeAction,
    SwipeDirection,
    TapAction,
)
from ..protocol.ledger import Rail
from ..protocol.renter import ErrorCode, LeaseClosed, TopupCreate
from .check_page import CheckPages
from .gateway_client import GatewayClient, GatewayError, GatewayProtocolError, GatewayRequestError, GatewayUnavailable
from .loops import sleep_or_stop
from .probes import active_devices, wall_clock_ms
from .store import HiddenJobRow, JobOutcome, LeafStatus, ValidatorStore, VerdictRow

logger = logging.getLogger(__name__)

JOB_MINUTES = (5, 10, 10, 15, 30)  # the lease's max_minutes, drawn like a renter's
HOLD_RECEIPT_INTERVALS = (1, 4)  # a job keeps the phone for this many receipt intervals (uniform)
HOLD_SHARE = 0.5  # ... but at most this share of the lease's minutes
EXTRA_ACTIONS = (1, 3)  # taps and swipes besides the two checks
MAX_CONCURRENT_JOBS = 8
RELEASE_RETRY_S = 1.0  # a lease a job could not release is released again after this, doubling ...
RELEASE_RETRY_MAX_S = 30.0  # ... up to this, until the gateway answers or the lease expires
MAX_PENDING_RELEASES = 64  # leases waiting to be released again (each job leaves at most one)
IDLE_RETRY_S = 60.0  # with no phone to test, look again this soon (not a whole per-device interval later)
ANSWER_MARGIN_S = 5.0  # waited beyond the gateway's own wait (it answers an action at most 2 s after its deadline)
CHECK_PAGE_ACTIONS = 4  # the check page must show within this many action timeouts (plus a reconnect grace)
ASPECT_TOLERANCE = 0.02
POLL_S = 0.5
RETRY_S = 0.5
FAILING_END_REASONS = frozenset({EndReason.DEVICE_LOST, EndReason.HOST_ERROR, EndReason.PROVISIONING_FAILED})
JOBS = METRICS.counter("spare_validator_hidden_jobs_total", "Hidden jobs by outcome.", ("outcome",))


class JobFailed(Exception):
    """The phone or its miner failed the job (counts against reliability)."""


class JobAborted(Exception):
    """The job could not run for reasons on the validator's or gateway's side (not counted)."""


@dataclass(frozen=True)
class HiddenJobSettings:
    """Timing and economics of hidden jobs; :meth:`from_settings` derives them from the profile."""

    challenge_base_url: str
    interval_s: float  # per device
    action_timeout_s: float  # the gateway's default action deadline
    provision_timeout_s: float  # the gateway's wait for a lease to start
    end_receipt_timeout_s: float  # the gateway's wait for the END receipt when a lease is released
    reconnect_grace_s: float  # how long a lease waits for its host to reconnect
    hold_s: tuple[float, float]  # range of a job's hold
    dev_network: bool
    topup_uusd: int = 20_000_000
    min_balance_uusd: int = 1_000_000

    @classmethod
    def from_settings(cls, settings: Settings) -> HiddenJobSettings:
        timing = settings.timing
        low, high = HOLD_RECEIPT_INTERVALS
        return cls(challenge_base_url=settings.validator.effective_challenge_base_url,
                   interval_s=timing.hidden_job_interval_s, action_timeout_s=timing.action_timeout_s,
                   provision_timeout_s=timing.provision_timeout_s, end_receipt_timeout_s=timing.end_receipt_timeout_s,
                   reconnect_grace_s=timing.lease_reconnect_grace_s,
                   hold_s=(low * timing.receipt_interval_s, high * timing.receipt_interval_s),
                   dev_network=settings.is_dev_network)

    @property
    def provision_wait_s(self) -> float:
        """Client timeout of a lease start (the gateway answers within its provisioning timeout)."""
        return self.provision_timeout_s + ANSWER_MARGIN_S

    def action_wait_s(self, action: ActionType) -> float:
        """Client timeout of an action (the gateway answers within the action's deadline plus 2 s)."""
        return ACTION_TIMEOUT_MS.get(action, int(self.action_timeout_s * 1000)) / 1000 + ANSWER_MARGIN_S

    @property
    def release_wait_s(self) -> float:
        """Client timeout of a release (the gateway waits up to the end-receipt timeout for the phone)."""
        return self.end_receipt_timeout_s + ANSWER_MARGIN_S

    @property
    def page_deadline_s(self) -> float:
        """How long the check page may take to show."""
        return CHECK_PAGE_ACTIONS * self.action_timeout_s + self.reconnect_grace_s

    @property
    def unavailable_s(self) -> float:
        """How long a step is retried while the gateway answers ``LEASE_NOT_ACTIVE`` for a lease that is still open:
        the host's reconnect grace, the ending of a lease whose host did not come back, and one action."""
        return self.reconnect_grace_s + self.end_receipt_timeout_s + self.action_timeout_s

    @property
    def watch_s(self) -> float:
        """How often the lease is checked during a pause: a gateway outage that could cost the phone's host its
        reconnect grace is noticed (and aborts the job) before the lease can end ``DEVICE_LOST``."""
        return max(POLL_S, self.reconnect_grace_s / 4)


@dataclass(frozen=True)
class JobTarget:
    """A phone to test: the gateway's offer of it and this validator's newest ``ok`` verdict on it."""

    offer: Offer
    verdict: VerdictRow

    @property
    def device_pub(self) -> str:
        return self.offer.device_pub


class Check(Enum):
    """The checks every job runs once."""

    SCREENSHOT = "screenshot"
    PAGE = "check_page"


Step = Check | TapAction | SwipeAction


@dataclass(frozen=True)
class JobPlan:
    """One job, drawn from its seed: the lease length, the check page's token, the steps in order, and the pauses
    before each step and before the release (together the hold)."""

    max_minutes: int
    token: str
    steps: tuple[Step, ...]
    pauses_s: tuple[float, ...]


def plan_job(seed: str, *, screen: ScreenInfo, hold_s: tuple[float, float]) -> JobPlan:
    """The job ``seed`` stands for (the same seed always gives the same job)."""
    rng = random.Random(seed)  # noqa: S311 (a reproducible script, not a secret)
    max_minutes = rng.choice(JOB_MINUTES)
    token = base64.urlsafe_b64encode(rng.randbytes(12)).decode("ascii")
    steps: list[Step] = [Check.SCREENSHOT, Check.PAGE]
    steps += [_extra_action(rng, screen) for _ in range(rng.randint(*EXTRA_ACTIONS))]
    rng.shuffle(steps)
    hold = min(rng.uniform(*hold_s), max_minutes * 60 * HOLD_SHARE)
    cuts = sorted(rng.uniform(0, hold) for _ in steps)
    pauses = tuple(end - start for start, end in zip([0.0, *cuts], [*cuts, hold], strict=True))
    return JobPlan(max_minutes=max_minutes, token=token, steps=tuple(steps), pauses_s=pauses)


def _extra_action(rng: random.Random, screen: ScreenInfo) -> TapAction | SwipeAction:
    if rng.random() < 0.5:
        return TapAction(x=rng.randrange(screen.width // 4, 3 * screen.width // 4),
                         y=rng.randrange(screen.height // 4, 3 * screen.height // 4))
    return SwipeAction(direction=rng.choice(list(SwipeDirection)))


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
                 pages: CheckPages, api_key_file: Path | None, current_attest_period: Callable[[], Awaitable[int]],
                 excluded_hotkeys: Callable[[], frozenset[str]] = frozenset, rng: random.Random | None = None,
                 clock_ms: Callable[[], int] | None = None) -> None:
        self._store = store
        self._gateway = gateway
        self._settings = settings
        self._pages = pages
        self._key_file = api_key_file
        self._current_attest_period = current_attest_period
        self._excluded = excluded_hotkeys
        self._rng = rng or random.SystemRandom()
        self._available_count = 0
        self._clock_ms = clock_ms or wall_clock_ms
        self._testing: set[str] = set()  # device_pubs with a job running
        self._releasing: set[asyncio.Task[None]] = set()  # leases a job could not release, released again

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

    async def candidates(self) -> list[JobTarget]:
        """Phones the gateway offers as available that this validator verified itself, by ``device_pub``."""
        offers = await self._gateway.devices()
        verified = await active_devices(self._store, await self._current_attest_period())
        excluded = self._excluded()
        out = [JobTarget(offer, verified[offer.device_pub]) for offer in offers
               if offer.status is DeviceStatus.AVAILABLE and offer.device_pub in verified
               and verified[offer.device_pub].miner_hotkey not in excluded]
        self._available_count = len(out)
        return sorted(out, key=lambda target: target.device_pub)

    async def pick(self) -> JobTarget | None:
        """A candidate without a running job, drawn uniformly (None: nothing to test)."""
        targets = [t for t in await self.candidates() if t.device_pub not in self._testing]
        return targets[self._rng.randrange(len(targets))] if targets else None

    def next_delay_s(self) -> float:
        """Time to the next job: one job per device per interval, jittered ×[0.5, 1.5); with no device to test, at
        most :data:`IDLE_RETRY_S`."""
        if self._available_count:
            base = self._settings.interval_s / self._available_count
        else:
            base = min(self._settings.interval_s, IDLE_RETRY_S)
        return base * (0.5 + self._rng.random())

    # ------------------------------------------------------------------ one job

    async def run_job(self, target: JobTarget, *, seed: str | None = None) -> HiddenJobRow | None:
        """Run one hidden job on ``target`` and store it. None if the lease could not even be created for reasons
        that are not the miner's (device busy, no funds, gateway down)."""
        seed = seed or secrets.token_hex(16)
        try:
            expected = await self._expected(target)
        except JobAborted as exc:
            logger.info("hidden job not started: %s", exc, extra={"device_pub": target.device_pub})
            return None
        plan = plan_job(seed, screen=expected.screen, hold_s=self._settings.hold_s)
        self._testing.add(target.device_pub)
        try:
            return await self._run(target, plan, seed, expected)
        finally:
            self._testing.discard(target.device_pub)

    async def _run(self, target: JobTarget, plan: JobPlan, seed: str, expected: _Expected) -> HiddenJobRow | None:
        started_ms = self._clock_ms()
        try:
            lease = await self._gateway.create_lease(
                LeaseCreate(device_pub=target.device_pub, max_minutes=plan.max_minutes),
                timeout_s=self._settings.provision_wait_s)
        except GatewayError as exc:
            logger.info("hidden job not started: %s", exc, extra={"event": "hidden_job_skipped",
                                                                   "device_pub": target.device_pub})
            return None
        outcome, reason, closed = JobOutcome.PASSED, "ok", None
        try:
            closed = await self._script(lease, plan, expected)
        except JobFailed as exc:
            outcome, reason = JobOutcome.FAILED, str(exc)[:300]
        except JobAborted as exc:
            outcome, reason = JobOutcome.ABORTED, str(exc)[:300]
        finally:
            self._pages.close(plan.token)
            if closed is None:
                closed = await self._close_quietly(lease.lease_id)
            if closed is None:
                self._release_later(lease)
        end = closed.lease.end_reason if closed is not None else None
        if outcome is JobOutcome.PASSED and end is not None and end in FAILING_END_REASONS:
            outcome, reason = JobOutcome.FAILED, f"lease ended {end.value}"
        return await self._record(lease, target.verdict, seed, outcome, reason, closed, started_ms)

    async def _expected(self, target: JobTarget) -> _Expected:
        """Attested model and release, and the screen of the phone's proven announcement on this validator's probe
        link, else of the gateway's offer (a phone reached only through the relay)."""
        verdict = target.verdict
        if verdict.model is None or verdict.android_release is None:
            raise JobAborted("device facts unknown")
        spec_json = await self._store.device_spec_json(target.device_pub, verdict.miner_hotkey)
        screen = DeviceSpec.model_validate_json(spec_json).screen if spec_json else target.offer.screen
        return _Expected(model=verdict.model, android_release=verdict.android_release, screen=screen)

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
            return await self._gateway.release(lease_id, timeout_s=self._settings.release_wait_s)
        except GatewayError:
            pass
        try:
            state = await self._gateway.get_lease(lease_id)
        except GatewayError as exc:
            logger.warning("could not close hidden-job lease: %s", exc, extra={"lease_id": lease_id})
            return None
        return state if isinstance(state, LeaseClosed) else None

    def _release_later(self, lease: Lease) -> None:
        """Release ``lease`` again until the gateway answers or the lease expires: a job the gateway broke off (a
        restart, an outage) could not end it, and the lease would hold the phone, and bill this validator, until its
        expiry (up to :data:`JOB_MINUTES`'s 30 minutes)."""
        if len(self._releasing) >= MAX_PENDING_RELEASES:
            return
        task = asyncio.create_task(self._keep_releasing(lease.lease_id, lease.expires_ms), name="hidden-job-release")
        self._releasing.add(task)
        task.add_done_callback(self._releasing.discard)

    async def _keep_releasing(self, lease_id: str, expires_ms: int | None) -> None:
        delay = RELEASE_RETRY_S
        while expires_ms is None or self._clock_ms() < expires_ms:
            await asyncio.sleep(delay)
            try:
                await self._gateway.release(lease_id, timeout_s=self._settings.release_wait_s)
            except GatewayRequestError:
                return  # the gateway knows the lease and will not release it: nothing left to retry
            except GatewayError:
                delay = min(2 * delay, RELEASE_RETRY_MAX_S)
                continue
            logger.info("hidden-job lease released once the gateway was back",
                        extra={"event": "hidden_job_lease_released", "lease_id": lease_id})
            return

    # ------------------------------------------------------------------ the script

    async def _script(self, lease: Lease, plan: JobPlan, expected: _Expected) -> LeaseClosed:
        lease_id = lease.lease_id
        if lease.status in (LeaseStatus.FAILED, LeaseStatus.ENDED):  # a lease start is answered active, or failed
            raise _ended(lease.end_reason)
        if lease.status is not LeaseStatus.ACTIVE:
            raise JobAborted(f"the gateway answered the lease start with a {lease.status.value} lease")
        for pause_s, step in zip(plan.pauses_s, plan.steps, strict=False):
            await self._hold(lease_id, pause_s)
            match step:
                case Check.SCREENSHOT:
                    await self._check_screenshot(lease_id, expected.screen)
                case Check.PAGE:
                    await self._check_page(lease_id, plan.token, expected)
                case _:
                    await self._act(lease_id, step)
        await self._hold(lease_id, plan.pauses_s[-1])
        try:
            return await self._gateway.release(lease_id, timeout_s=self._settings.release_wait_s)
        except GatewayError as exc:
            raise JobAborted(f"release: {exc}") from None

    async def _hold(self, lease_id: str, seconds: float) -> None:
        """Keep the phone for ``seconds`` without acting; the lease is checked every
        :attr:`~HiddenJobSettings.watch_s`."""
        loop = asyncio.get_running_loop()
        end = loop.time() + seconds
        while (left := end - loop.time()) > 0:
            await asyncio.sleep(min(left, self._settings.watch_s))
            await self._lease_state(lease_id)

    async def _lease_state(self, lease_id: str) -> Lease:
        """The lease while it is open. Raises once it has ended (a failure if it ended for the phone's reasons) or
        when the gateway cannot tell (an abort)."""
        try:
            state = await self._gateway.get_lease(lease_id)
        except GatewayError as exc:
            raise JobAborted(f"lease status: {exc}") from None
        if isinstance(state, LeaseClosed):
            raise _ended(state.lease.end_reason)
        if state.status in (LeaseStatus.FAILED, LeaseStatus.ENDED):
            raise _ended(state.end_reason)
        return state

    async def _check_screenshot(self, lease_id: str, screen: ScreenInfo) -> None:
        result = await self._act(lease_id, ScreenshotAction())
        if result.image_jpeg_b64 is None:
            raise JobFailed("screenshot without an image")
        try:
            data = b64d(result.image_jpeg_b64)
        except ValueError:
            raise JobFailed("screenshot is not base64") from None
        width, height = await asyncio.to_thread(_jpeg_size, data)
        expected = screen.width / screen.height
        if abs(width / height - expected) > ASPECT_TOLERANCE * expected:
            raise JobFailed(f"screenshot aspect {width}x{height} does not match {screen.width}x{screen.height}")

    async def _check_page(self, lease_id: str, token: str, expected: _Expected) -> None:
        """Open the check page and wait until all of its texts show (the job's own page, served by this validator
        until the job ends)."""
        texts = self._pages.open(token, model=expected.model, android_release=expected.android_release,
                                 screen=expected.screen)
        await self._act(lease_id, OpenUrlAction(url=check_url(self._settings.challenge_base_url, token)))
        loop = asyncio.get_running_loop()
        end = loop.time() + self._settings.page_deadline_s
        while True:
            result = await self._act(lease_id, ListElementsAction())
            missing = set(texts) - {element.text for element in result.elements or ()}
            if not missing:
                return
            if loop.time() >= end:
                never = "" if self._pages.loads(token) else "; the page was never loaded"
                raise JobFailed(f"check page incomplete: {len(missing)} of {len(texts)} texts missing{never}")
            await asyncio.sleep(POLL_S)

    async def _act(self, lease_id: str, action: Action) -> ActionResult:
        """Run one action. While the gateway answers ``LEASE_NOT_ACTIVE`` for a lease that is still open (its host is
        reconnecting), the action is retried, for up to :attr:`~HiddenJobSettings.unavailable_s`."""
        name = action.action.value
        loop = asyncio.get_running_loop()
        give_up = loop.time() + self._settings.unavailable_s
        while True:
            try:
                result = await self._gateway.action(lease_id, action,
                                                    timeout_s=self._settings.action_wait_s(action.action))
            except GatewayRequestError as exc:
                if exc.code is not ErrorCode.LEASE_NOT_ACTIVE:
                    raise JobAborted(f"{name}: {exc}") from None
                await self._lease_state(lease_id)  # raises once the lease has ended
                if loop.time() >= give_up:
                    raise JobAborted(f"{name}: the lease stayed unavailable") from None
                await asyncio.sleep(RETRY_S)
                continue
            except GatewayUnavailable as exc:
                raise _unavailable(name, exc) from None
            except GatewayProtocolError as exc:
                raise JobAborted(f"{name}: {exc}") from None
            if not result.ok:
                raise JobFailed(f"{name} failed: {result.error_code.value if result.error_code else 'error'}")
            return result

    # ------------------------------------------------------------------ loop

    async def run(self, stop: asyncio.Event) -> None:
        """Start jobs until ``stop``, spaced by :meth:`next_delay_s`, at most :data:`MAX_CONCURRENT_JOBS` at once.
        Jobs still running then are cancelled (each releases its lease first)."""
        jobs: set[asyncio.Task[HiddenJobRow | None]] = set()
        try:
            while not stop.is_set():
                try:
                    if len(jobs) < MAX_CONCURRENT_JOBS and await self.ensure_account():
                        target = await self.pick()
                        if target is not None:
                            job = asyncio.create_task(self._run_logged(target), name="hidden-job")
                            jobs.add(job)
                            job.add_done_callback(jobs.discard)
                except asyncio.CancelledError:
                    raise
                except GatewayError as exc:
                    logger.info("hidden jobs paused: %s", exc, extra={"event": "hidden_jobs_paused"})
                except Exception:
                    logger.exception("hidden job scheduling failed", extra={"event": "hidden_job_crashed"})
                if await sleep_or_stop(stop, self.next_delay_s()):
                    return
        finally:
            for job in jobs:
                job.cancel()
            await asyncio.gather(*jobs, return_exceptions=True)
            releasing = list(self._releasing)  # also those the cancelled jobs just left
            for task in releasing:
                task.cancel()
            await asyncio.gather(*releasing, return_exceptions=True)

    async def _run_logged(self, target: JobTarget) -> HiddenJobRow | None:
        try:
            return await self.run_job(target)
        except Exception:
            logger.exception("hidden job crashed", extra={"event": "hidden_job_crashed",
                                                          "device_pub": target.device_pub})
            return None


def _ended(reason: EndReason | None) -> Exception:
    """A lease that ended: the miner's failure for the phone's own end reasons, an abort for any other."""
    if reason is not None and reason in FAILING_END_REASONS:
        return JobFailed(f"lease ended {reason.value}")
    return JobAborted(f"lease ended {reason.value if reason is not None else 'without a reason'}")


def _unavailable(step: str, exc: GatewayUnavailable) -> Exception:
    """A 5xx or no answer: the phone's failure only when the gateway says the phone did not answer in time."""
    if exc.code is ErrorCode.ACTION_TIMEOUT:
        return JobFailed(f"{step} timed out on the phone")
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
