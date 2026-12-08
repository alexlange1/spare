"""Small asyncio helpers shared by the validator's background loops, and the supervisor that keeps them running."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable

logger = logging.getLogger(__name__)

RESTART_MIN_S = 1.0
RESTART_MAX_S = 60.0


async def sleep_or_stop(stop: asyncio.Event, seconds: float) -> bool:
    """Sleep ``seconds`` or until ``stop`` is set. Returns True if ``stop`` is set."""
    if stop.is_set():
        return True
    try:
        await asyncio.wait_for(stop.wait(), timeout=max(0.0, seconds))
    except TimeoutError:
        return False
    return True


async def run_periodic(name: str, stop: asyncio.Event, interval_s: float | Callable[[], float],
                       step: Callable[[], Awaitable[object]]) -> None:
    """Run ``step`` every ``interval_s`` seconds until ``stop`` is set.

    A failing step is logged and retried at the next tick; cancellation propagates. ``interval_s`` may be a
    callable, re-read after every step (for jittered or load-dependent schedules).
    """
    while not stop.is_set():
        try:
            await step()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("%s step failed", name, extra={"event": "loop_step_failed", "loop": name})
        delay = interval_s() if callable(interval_s) else interval_s
        if await sleep_or_stop(stop, delay):
            return


class LoopSupervisor:
    """Runs the validator's long-lived loops until ``stop``: a loop that raises is logged and started again after a
    backoff (1 s doubling to 60 s), so one unexpected error (a locked database, a changed event layout) never ends
    the process. :attr:`down` names the loops waiting to be restarted (readiness)."""

    def __init__(self, stop: asyncio.Event) -> None:
        self._stop = stop
        self.down: set[str] = set()

    async def run(self, name: str, loop: Callable[[], Awaitable[object]]) -> None:
        """Run ``loop()`` until it returns or ``stop`` is set, restarting it after a failure."""
        delay = RESTART_MIN_S
        while not self._stop.is_set():
            try:
                await loop()
                return
            except asyncio.CancelledError:
                raise
            except Exception:
                self.down.add(name)
                logger.exception("%s loop crashed, restarting in %.0f s", name, delay,
                                 extra={"event": "loop_crashed", "loop": name})
            if await sleep_or_stop(self._stop, delay):
                return
            self.down.discard(name)
            delay = min(RESTART_MAX_S, 2 * delay)
