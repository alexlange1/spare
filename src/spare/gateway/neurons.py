"""A periodically refreshed view of the subnet's neurons, for hub and relay access checks."""

from __future__ import annotations

import asyncio
import logging
import time

from ..chain.adapter import ChainAdapter, ChainError, MetagraphView

log = logging.getLogger(__name__)


class NeuronCache:
    """Who is registered on the subnet and who holds a validator permit.

    :meth:`run` refreshes every ``refresh_s``. A lookup that misses triggers one extra refresh, at most every
    ``min_miss_refresh_s``, so a freshly registered miner does not wait a whole refresh interval.
    """

    def __init__(self, chain: ChainAdapter, netuid: int, *, refresh_s: float = 30.0,
                 min_miss_refresh_s: float = 2.0) -> None:
        self._chain = chain
        self._netuid = netuid
        self._refresh_s = refresh_s
        self._min_miss_refresh_s = min_miss_refresh_s
        self._view: MetagraphView | None = None
        self._last_refresh = 0.0
        self._lock = asyncio.Lock()

    @property
    def view(self) -> MetagraphView | None:
        return self._view

    @property
    def ready(self) -> bool:
        return self._view is not None

    async def refresh(self) -> MetagraphView | None:
        """Read the metagraph now (keeps the last good view on failure)."""
        async with self._lock:
            self._last_refresh = time.monotonic()
            try:
                self._view = await self._chain.metagraph(self._netuid)
            except ChainError as exc:
                log.warning("metagraph refresh failed: %s", type(exc).__name__, extra={"event": "metagraph_failed"})
            return self._view

    async def _lookup(self, hotkey: str) -> bool:
        view = self._view
        if view is not None and view.by_hotkey(hotkey) is not None:
            return True
        if time.monotonic() - self._last_refresh >= self._min_miss_refresh_s:
            view = await self.refresh()
        return view is not None and view.by_hotkey(hotkey) is not None

    async def is_registered(self, hotkey: str) -> bool:
        """True if ``hotkey`` is a registered neuron of the subnet."""
        return await self._lookup(hotkey)

    async def has_permit(self, hotkey: str) -> bool:
        """True if ``hotkey`` holds a validator permit on the subnet."""
        if not await self._lookup(hotkey):
            return False
        view = self._view
        neuron = view.by_hotkey(hotkey) if view is not None else None
        if neuron is not None and neuron.validator_permit:
            return True
        if time.monotonic() - self._last_refresh >= self._min_miss_refresh_s:
            view = await self.refresh()
            neuron = view.by_hotkey(hotkey) if view is not None else None
        return neuron is not None and neuron.validator_permit

    async def run(self) -> None:
        """Refresh forever."""
        while True:
            await self.refresh()
            await asyncio.sleep(self._refresh_s)
