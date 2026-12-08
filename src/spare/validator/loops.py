"""Small asyncio helpers shared by the validator's background loops."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable

logger = logging.getLogger(__name__)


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
