"""Chain reading for the validator: a metagraph cache and an incremental scanner from the chain cursor.

:class:`ChainWatcher` walks finalized blocks ``(cursor, finalized]`` in bounded steps and stores, idempotently:

* buyback events (``AddStakeBurn`` by any signer and ``GammaMinted``; the scorer keeps only burns signed by the
  published buyback coldkey);
* commitments of every registered hotkey: the owner's ``sp1`` ledger commitments and every miner's ``sd1``
  device-set commitment. ``get_commitment`` is polled at the scan's end block and ``commitment_history``
  backfills everything since the hotkey's last ingested commitment, so nothing written between polls is lost;
* emission snapshots and TAO/USD at deterministic stride blocks;
* the timestamps of every block it stored something for (chain time, never a local clock).

The cursor only moves after a step is stored, so a crash repeats a step and the upserts make that harmless.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable

from ..chain import SubnetNotFound
from ..chain.adapter import ChainAdapter, ChainError, MetagraphView, StateUnavailable
from ..protocol.attest import parse_device_set_payload
from ..protocol.ledger import parse_commitment_payload
from .loops import sleep_or_stop
from .store import BuybackRow, DeviceSetRow, SnapshotRow, ValidatorStore

logger = logging.getLogger(__name__)

DEFAULT_MAX_SCAN_BLOCKS = 500
EMISSION_STRIDE_DIVISOR = 10  # one emission snapshot every attest_period_blocks / 10 blocks


def emission_stride(attest_period_blocks: int) -> int:
    """Blocks between emission snapshots. Every validator uses the same stride, so the same blocks."""
    return max(1, attest_period_blocks // EMISSION_STRIDE_DIVISOR)


class MetagraphCache:
    """The latest metagraph, refreshed at most every ``max_age_s`` seconds (a stale copy beats no copy)."""

    def __init__(self, chain: ChainAdapter, netuid: int, *, max_age_s: float = 12.0) -> None:
        self._chain = chain
        self._netuid = netuid
        self._max_age_s = max_age_s
        self._view: MetagraphView | None = None
        self._fetched = 0.0
        self._lock = asyncio.Lock()

    @property
    def view(self) -> MetagraphView | None:
        return self._view

    async def get(self, *, force: bool = False) -> MetagraphView:
        """The cached metagraph, refreshed when older than ``max_age_s``. Raises ChainError without any copy."""
        async with self._lock:
            fresh = self._view is not None and time.monotonic() - self._fetched < self._max_age_s
            if fresh and not force:
                assert self._view is not None
                return self._view
            try:
                self._view = await self._chain.metagraph(self._netuid)
                self._fetched = time.monotonic()
            except ChainError:
                if self._view is None:
                    raise
                logger.warning("metagraph refresh failed, using the cached copy", extra={"event": "metagraph_stale"})
            return self._view

    async def is_registered(self, hotkey: str) -> bool:
        """True if ``hotkey`` holds a UID on the subnet (refreshing once if it is not in the cached copy)."""
        view = await self.get()
        if view.by_hotkey(hotkey) is not None:
            return True
        view = await self.get(force=True)
        return view.by_hotkey(hotkey) is not None


CommitmentListener = Callable[[], Awaitable[None]]


class ChainWatcher:
    """Incremental, idempotent chain scanner (see the module docstring)."""

    def __init__(self, chain: ChainAdapter, store: ValidatorStore, *, netuid: int, attest_period_blocks: int,
                 backfill_blocks: int, owner_hotkey: Callable[[], str | None],
                 max_scan_blocks: int = DEFAULT_MAX_SCAN_BLOCKS) -> None:
        self._chain = chain
        self._store = store
        self._netuid = netuid
        self._stride = emission_stride(attest_period_blocks)
        self._backfill = max(0, backfill_blocks)
        self._owner_hotkey = owner_hotkey
        self._max_scan = max(1, max_scan_blocks)
        self._finalized: int | None = None
        self.listeners: list[CommitmentListener] = []

    @property
    def last_finalized(self) -> int | None:
        """The finalized head seen by the last scan."""
        return self._finalized

    async def caught_up(self, lag_blocks: int = 4) -> bool:
        cursor = await self._store.chain_cursor()
        return cursor is not None and self._finalized is not None and cursor >= self._finalized - lag_blocks

    async def scan_once(self) -> int:
        """Scan one bounded step. Returns the number of blocks scanned (0 when caught up)."""
        finalized = await self._chain.finalized_block()
        self._finalized = finalized
        cursor = await self._store.chain_cursor()
        if cursor is None:
            cursor = max(-1, finalized - self._backfill - 1)
        end = min(finalized, cursor + self._max_scan)
        if end <= cursor:
            return 0
        start = cursor + 1
        try:
            await self._scan(start, end)
        except StateUnavailable as exc:
            logger.error("chain state for blocks %d..%d is pruned on this node, skipping them: %s", start, end, exc,
                         extra={"event": "scan_pruned"})
        await self._store.set_chain_cursor(end)
        for listener in list(self.listeners):
            await listener()
        return end - start + 1

    async def scan_to_head(self, *, max_steps: int = 1000) -> None:
        """Scan until caught up with the finalized head (bounded by ``max_steps``)."""
        for _ in range(max_steps):
            if await self.scan_once() == 0:
                return

    async def run(self, stop: asyncio.Event, *, interval_s: float) -> None:
        """Scan forever (until ``stop``), sleeping ``interval_s`` whenever caught up. A failed step (chain error, or
        any defect, such as an event layout a runtime upgrade changed) is logged and retried after the interval."""
        while not stop.is_set():
            try:
                scanned = await self.scan_once()
            except ChainError as exc:
                logger.warning("chain scan failed: %s", exc, extra={"event": "scan_failed"})
                scanned = 0
            except Exception:
                logger.exception("chain scan step failed", extra={"event": "scan_failed"})
                scanned = 0
            if scanned == 0:
                await sleep_or_stop(stop, interval_s)

    # ------------------------------------------------------------------ one step

    async def _scan(self, start: int, end: int) -> None:
        times: dict[int, int] = {}
        await self._scan_buybacks(start, end, times)
        await self._scan_commitments(start, end, times)
        await self._scan_snapshots(start, end, times)
        await self._store.put_block_times(sorted(times.items()))
        logger.debug("scanned blocks %d..%d", start, end, extra={"event": "scan_step"})

    async def _timestamp(self, block: int, times: dict[int, int]) -> int:
        if block not in times:
            cached = await self._store.block_time(block)
            times[block] = cached if cached is not None else await self._chain.block_timestamp_ms(block)
        return times[block]

    async def _scan_buybacks(self, start: int, end: int, times: dict[int, int]) -> None:
        events = await self._chain.buyback_events(self._netuid, start, end)
        rows = [BuybackRow(e.block, e.extrinsic_index, e.kind, e.signer_coldkey, e.hotkey, e.amount_rao)
                for e in events]
        for row in rows:
            await self._timestamp(row.block, times)
        await self._store.put_buybacks(rows)

    async def _scan_snapshots(self, start: int, end: int, times: dict[int, int]) -> None:
        first = -(-start // self._stride) * self._stride
        for block in range(first, end + 1, self._stride):
            if await store_snapshot(self._chain, self._store, self._netuid, block) is not None:
                await self._timestamp(block, times)

    async def _scan_commitments(self, start: int, end: int, times: dict[int, int]) -> None:
        try:
            view = await self._chain.metagraph(self._netuid, end)
        except SubnetNotFound:
            return
        hotkeys = {n.hotkey for n in view.neurons}
        owner = self._owner_hotkey() or view.owner_hotkey
        hotkeys.add(owner)
        for hotkey in sorted(hotkeys):
            latest = await self._chain.get_commitment(self._netuid, hotkey, block=end)
            if latest is None:
                continue
            seen = await self._store.watch_block(hotkey)
            if seen is not None and latest.block <= seen:
                continue
            first = max(start, (seen + 1) if seen is not None else start)
            history = await self._chain.commitment_history(self._netuid, hotkey, first, end)
            if not any(c.block == latest.block for c in history) and latest.block >= first:
                history.append(latest)
            for view_item in sorted(history, key=lambda c: c.block):
                await self._ingest_commitment(hotkey, view_item.block, view_item.data, owner, times)
            await self._store.set_watch_block(hotkey, latest.block)

    async def _ingest_commitment(self, hotkey: str, block: int, data: str, owner: str, times: dict[int, int]) -> None:
        if hotkey == owner:
            ledger = parse_commitment_payload(data)
            if ledger is not None:
                ts = await self._timestamp(block, times)
                await self._store.put_owner_commitments([(ledger[0], ledger[1], block, ts)])
                return
        device_set = parse_device_set_payload(data)
        if device_set is not None:
            await self._timestamp(block, times)
            period, count, root = device_set
            await self._store.put_device_set_commitment(DeviceSetRow(hotkey, block, period, count, root, None))


async def store_snapshot(chain: ChainAdapter, store: ValidatorStore, netuid: int, block: int) -> SnapshotRow | None:
    """Read (or reuse) the emission snapshot and TAO/USD at ``block`` (None before the subnet existed)."""
    existing = await store.snapshots(block, block)
    if existing:
        return existing[0]
    try:
        snapshot = await chain.emission_snapshot(netuid, block)
    except SubnetNotFound:
        return None
    tao_usd = await chain.tao_usd_uusd(block)
    row = SnapshotRow(block, snapshot.tempo, snapshot.miner_alpha_rao_per_tempo, snapshot.moving_price_rao, tao_usd)
    await store.put_snapshot(row)
    return row


async def block_timestamp(chain: ChainAdapter, store: ValidatorStore, block: int) -> int:
    """Timestamp of ``block`` from the store, else from the chain (and stored)."""
    cached = await store.block_time(block)
    if cached is not None:
        return cached
    ts = await chain.block_timestamp_ms(block)
    await store.put_block_times([(block, ts)])
    return ts


async def last_block_at_or_before(chain: ChainAdapter, store: ValidatorStore, ts_ms: int, head: int) -> int | None:
    """The highest block ``<= head`` whose timestamp is ``<= ts_ms`` (binary search; timestamps increase)."""
    if head < 0 or await block_timestamp(chain, store, 0) > ts_ms:
        return None
    lo, hi = 0, head
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if await block_timestamp(chain, store, mid) <= ts_ms:
            lo = mid
        else:
            hi = mid - 1
    return lo

