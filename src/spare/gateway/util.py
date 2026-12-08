"""Small shared helpers for the gateway: the gateway clock, tracked background tasks and a token bucket."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Awaitable, Callable

log = logging.getLogger(__name__)

Clock = Callable[[], int]
"""Gateway clock: Unix time in milliseconds. Lease, ledger and period times all use it."""

MS_PER_MIN = 60_000
DAY_MS = 86_400_000


def wall_clock_ms() -> int:
    """The default gateway clock."""
    return time.time_ns() // 1_000_000


class TaskSupervisor:
    """Owns the gateway's long-running background tasks.

    Every loop runs as a named task. A loop that crashes is logged and restarted after ``restart_delay_s``
    (financial loops are idempotent, so a restart is safe). :meth:`stop` cancels all of them and waits.
    """

    def __init__(self, *, restart_delay_s: float = 1.0) -> None:
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._restart_delay_s = restart_delay_s
        self._stopping = False

    def start(self, name: str, factory: Callable[[], Awaitable[None]]) -> None:
        """Run ``factory()`` as the loop ``name`` until :meth:`stop` (restarting it after a crash)."""
        if name in self._tasks:
            raise ValueError(f"task {name!r} already running")
        self._tasks[name] = asyncio.create_task(self._run(name, factory), name=f"gateway:{name}")

    def spawn(self, name: str, coro: Awaitable[None]) -> asyncio.Task[None]:
        """Run a one-off coroutine as a tracked task (cancelled on :meth:`stop`, errors logged)."""

        async def wrapper() -> None:
            try:
                await coro
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("background task failed", extra={"event": "task_failed", "task": name})

        key = f"{name}#{id(coro)}"
        task = asyncio.create_task(wrapper(), name=f"gateway:{name}")
        self._tasks[key] = task
        task.add_done_callback(lambda _t: self._tasks.pop(key, None))
        return task

    async def _run(self, name: str, factory: Callable[[], Awaitable[None]]) -> None:
        while not self._stopping:
            try:
                await factory()
                return
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("background loop crashed, restarting", extra={"event": "loop_crashed", "task": name})
                await asyncio.sleep(self._restart_delay_s)

    async def stop(self) -> None:
        """Cancel every task and wait for them to finish."""
        self._stopping = True
        tasks = list(self._tasks.values())
        for task in tasks:
            task.cancel()
        for task in tasks:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        self._tasks.clear()

    @property
    def names(self) -> list[str]:
        return sorted(self._tasks)


class TokenBucket:
    """A per-key token bucket (in-process). ``allow(key)`` takes one token if available."""

    def __init__(self, rate_per_s: float, burst: int, *, monotonic: Callable[[], float] = time.monotonic) -> None:
        if rate_per_s <= 0 or burst < 1:
            raise ValueError("rate must be > 0 and burst >= 1")
        self._rate = rate_per_s
        self._burst = float(burst)
        self._monotonic = monotonic
        self._state: dict[str, tuple[float, float]] = {}

    def allow(self, key: str) -> bool:
        now = self._monotonic()
        tokens, last = self._state.get(key, (self._burst, now))
        tokens = min(self._burst, tokens + (now - last) * self._rate)
        if tokens < 1.0:
            self._state[key] = (tokens, now)
            return False
        self._state[key] = (tokens - 1.0, now)
        if len(self._state) > 100_000:  # bound memory: forget the fullest buckets
            self._state = {k: v for k, v in self._state.items() if v[0] < self._burst}
        return True
