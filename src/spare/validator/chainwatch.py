"""Chain reading for the validator: a metagraph cache, cached head reads and an incremental scanner from the chain
cursor.

:class:`ChainWatcher` walks finalized blocks ``(cursor, finalized]`` in bounded steps and stores, idempotently:

* buyback events (``AddStakeBurn`` by any signer and ``GammaMinted``; the scorer keeps only burns signed by the
  published buyback coldkey);
* commitments: the owner's ``sp1`` ledger commitments every step, every registered hotkey's (the miners' ``sd1``
  device-set commitments) at most once per ``poll_blocks`` blocks, because that read costs a metagraph and one read
  per hotkey. The chain keeps only a hotkey's newest record, which names the block it was written in, and the state
  just before that block holds the record before it: every read walks back through all records written since the
  hotkey's newest ingested one, so nothing written between two reads is lost while the node keeps that state;
* emission snapshots and TAO/USD at deterministic stride blocks;
* the timestamps of every block it stored something for (chain time, never a local clock).

The cursor only moves after a step is stored, so a crash repeats a step and the upserts make that harmless.

State the node no longer keeps (``StateUnavailable``; configure ``Settings.chain_archive_endpoints`` to read it from
an archive) makes a **gap**: a step the node cannot read, or the older part of a commitment walk it cuts short, is
recorded in ``scan_gaps`` with its chain timestamps and logged as an error. A hotkey's newest record is always read at
a block the node still has, so it is never lost. While a gap is recorded the validator is not ready, and the ledger
checks report a period whose commitment may lie in one as ``unknown`` instead of blaming the gateway.
:meth:`ChainWatcher.retry_gap` reads the oldest gap again (it succeeds once an archive serves it); a gap older than
anything the validator keeps is pruned (:mod:`spare.validator.retention`).
"""

from __future__ import annotations

import asyncio
import logging
import math
import time
from collections.abc import Awaitable, Callable

from ..chain import SubnetNotFound
from ..chain.adapter import ChainAdapter, ChainError, CommitmentView, MetagraphView, StateUnavailable
from ..obs import METRICS
from ..protocol.attest import parse_device_set_payload
from ..protocol.ledger import parse_commitment_payload
from .loops import sleep_or_stop
from .store import (
    META_COMMITMENTS_POLLED,
    META_SCAN_FLOOR,
    BuybackRow,
    DeviceSetRow,
    GapRow,
    SnapshotRow,
    ValidatorStore,
)

logger = logging.getLogger(__name__)

DEFAULT_MAX_SCAN_BLOCKS = 500
EMISSION_STRIDE_DIVISOR = 10  # one emission snapshot every attest_period_blocks / 10 blocks
COMMITMENT_POLL_BLOCKS = 32  # every hotkey's commitment is read at least this often (and 8 times per attest period)
GAP_RETRY_S = 60.0  # a recorded gap is read again at most this often while the scan is caught up
MIN_MISS_REFRESH_S = 2.0
HEAD_MAX_AGE_S = 1.0  # a cached head or finalized block serves every caller this long
HEAD_MIN_AGE_S = 0.25  # a caller that needs a newer value gets a read only once the cached one is this old
GAPS = METRICS.counter("spare_validator_scan_gaps_total", "Block ranges the chain scan could not read (pruned "
                                                          "state on the node and no archive endpoint).")


def emission_stride(attest_period_blocks: int) -> int:
    """Blocks between emission snapshots. Every validator uses the same stride, so the same blocks."""
    return max(1, attest_period_blocks // EMISSION_STRIDE_DIVISOR)


def commitment_poll_blocks(attest_period_blocks: int) -> int:
    """Blocks between two reads of every hotkey's commitment: at most :data:`COMMITMENT_POLL_BLOCKS`, at least
    eight reads per attestation period (miners commit once per period)."""
    return max(1, min(COMMITMENT_POLL_BLOCKS, attest_period_blocks // 8))


class MetagraphCache:
    """The latest metagraph, refreshed at most every ``max_age_s`` seconds (a stale copy beats no copy).

    :meth:`is_registered` answers from the cached copy's hotkeys. A hotkey it does not hold refreshes the copy at most
    once per ``min_miss_refresh_s``: anyone can sign a probe-link upgrade with a fresh key, so misses must not drive
    chain reads. Calls that wait for a refresh share it."""

    def __init__(self, chain: ChainAdapter, netuid: int, *, max_age_s: float = 12.0,
                 min_miss_refresh_s: float = MIN_MISS_REFRESH_S) -> None:
        self._chain = chain
        self._netuid = netuid
        self._max_age_s = max_age_s
        self._min_miss_refresh_s = min_miss_refresh_s
        self._view: MetagraphView | None = None
        self._hotkeys: frozenset[str] = frozenset()
        self._fetched = -math.inf  # monotonic time the last successful read ended
        self._started = -math.inf  # monotonic time the last read started
        self._lock = asyncio.Lock()

    @property
    def view(self) -> MetagraphView | None:
        return self._view

    async def get(self, *, force: bool = False) -> MetagraphView:
        """The cached metagraph, refreshed when older than ``max_age_s`` or on ``force`` (unless a read that ended
        after this call began refreshed it meanwhile). Raises ChainError without any copy."""
        asked = time.monotonic()
        async with self._lock:
            if self._view is not None and (self._fetched >= asked
                                           or (not force and time.monotonic() - self._fetched < self._max_age_s)):
                return self._view
            self._started = time.monotonic()
            try:
                view = await self._chain.metagraph(self._netuid)
            except ChainError:
                if self._view is None:
                    raise
                logger.warning("metagraph refresh failed, using the cached copy", extra={"event": "metagraph_stale"})
                return self._view
            self._view, self._hotkeys = view, frozenset(n.hotkey for n in view.neurons)
            self._fetched = time.monotonic()
            return view

    async def is_registered(self, hotkey: str) -> bool:
        """True if ``hotkey`` holds a UID on the subnet (a miss reads the chain at most once per
        ``min_miss_refresh_s``)."""
        await self.get()
        if hotkey in self._hotkeys:
            return True
        if time.monotonic() - self._started < self._min_miss_refresh_s:
            return False
        await self.get(force=True)
        return hotkey in self._hotkeys


class CachedBlock:
    """A block number the validator reads often (the chain head or the finalized block), from a chain read made at
    most once per :data:`HEAD_MAX_AGE_S`. A caller that needs a newer value (``fresh``) gets a read only once the
    cached value is :data:`HEAD_MIN_AGE_S` old, and callers that arrive while a read is under way share it. So
    whatever arrives from outside (bundles on probe links, spec changes that wake the bundle checks) drives at most
    one read per :data:`HEAD_MIN_AGE_S`."""

    def __init__(self, read: Callable[[], Awaitable[int]]) -> None:
        self._read = read
        self._value: int | None = None
        self._read_at = -math.inf  # monotonic time of the last read
        self._lock = asyncio.Lock()

    async def get(self, *, fresh: bool = False) -> int:
        """The cached block number, read again when it is older than :data:`HEAD_MAX_AGE_S` (``fresh``:
        :data:`HEAD_MIN_AGE_S`). Raises the read's ChainError."""
        async with self._lock:
            if self._value is None or time.monotonic() - self._read_at >= (HEAD_MIN_AGE_S if fresh
                                                                            else HEAD_MAX_AGE_S):
                self._value = await self._read()
                self._read_at = time.monotonic()
            return self._value


CommitmentListener = Callable[[], Awaitable[None]]


class ChainWatcher:
    """Incremental, idempotent chain scanner (see the module docstring)."""

    def __init__(self, chain: ChainAdapter, store: ValidatorStore, *, netuid: int, attest_period_blocks: int,
                 backfill_blocks: int, owner_hotkey: Callable[[], str | None],
                 max_scan_blocks: int = DEFAULT_MAX_SCAN_BLOCKS, poll_blocks: int | None = None) -> None:
        self._chain = chain
        self._store = store
        self._netuid = netuid
        self._stride = emission_stride(attest_period_blocks)
        self._backfill = max(0, backfill_blocks)
        self._owner_hotkey = owner_hotkey
        self._max_scan = max(1, max_scan_blocks)
        self._poll_blocks = max(1, poll_blocks or commitment_poll_blocks(attest_period_blocks))
        self._finalized: int | None = None
        self._owner: str | None = None  # the subnet owner of the last metagraph read (None: read everyone next)
        self._gap_retry_at = -math.inf
        self.device_sets_seen = 0  # sd1 commitments ingested by this process (the device-set resolver's cue)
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
            await self._store.set_meta(META_SCAN_FLOOR, str(cursor + 1))
        end = min(finalized, cursor + self._max_scan)
        if end <= cursor:
            return 0
        start = cursor + 1
        try:
            await self._scan(start, end)
        except StateUnavailable as exc:
            await self._gap(start, end, str(exc))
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
        """Scan forever (until ``stop``), sleeping ``interval_s`` whenever caught up and then reading a recorded gap
        again (at most every :data:`GAP_RETRY_S`). A failed step (chain error, or any defect, such as an event layout
        a runtime upgrade changed) is logged and retried after the interval."""
        while not stop.is_set():
            try:
                scanned = await self.scan_once()
                if scanned == 0 and time.monotonic() >= self._gap_retry_at:
                    self._gap_retry_at = time.monotonic() + GAP_RETRY_S
                    await self.retry_gap()
            except ChainError as exc:
                logger.warning("chain scan failed: %s", exc, extra={"event": "scan_failed"})
                scanned = 0
            except Exception:
                logger.exception("chain scan step failed", extra={"event": "scan_failed"})
                scanned = 0
            if scanned == 0:
                await sleep_or_stop(stop, interval_s)

    async def retry_gap(self) -> bool:
        """Read the oldest recorded gap again, at most ``max_scan_blocks`` of it: its buybacks, snapshots and every
        hotkey's commitments written in it (an archive endpoint added since serves them). Returns True if those
        blocks were read, so the gap shrank or closed."""
        gaps = await self._store.scan_gaps()
        if not gaps:
            return False
        gap = gaps[0]
        end = min(gap.end, gap.start + self._max_scan - 1)
        times: dict[int, int] = {}
        try:
            await self._scan_buybacks(gap.start, end, times)
            await self._scan_snapshots(gap.start, end, times)
            await self._commitments_in(gap.start, end, times)
        except StateUnavailable as exc:
            logger.info("scan gap %d..%d is still unreadable: %s", gap.start, gap.end, exc,
                        extra={"event": "scan_gap_unreadable"})
            return False
        await self._store.put_block_times(sorted(times.items()))
        next_ms = await block_timestamp(self._chain, self._store, end + 1) if end < gap.end else gap.end_ms
        await self._store.shrink_gap(gap.start, end + 1, next_ms)
        logger.info("scan gap blocks %d..%d read", gap.start, end, extra={"event": "scan_gap_read"})
        return True

    # ------------------------------------------------------------------ one step

    async def _scan(self, start: int, end: int) -> None:
        """One step: buybacks, commitments, snapshots. A part the node's pruned state cannot serve does not stop the
        others (the newest commitments are read at ``end`` even when older blocks are gone); the step then raises
        StateUnavailable after storing what it read."""
        times: dict[int, int] = {}
        unread: StateUnavailable | None = None
        for part in (self._scan_buybacks, self._scan_commitments, self._scan_snapshots):
            try:
                await part(start, end, times)
            except StateUnavailable as exc:
                unread = exc
        await self._store.put_block_times(sorted(times.items()))
        if unread is not None:
            raise unread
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
        """The owner's new commitments every step; every hotkey's once ``poll_blocks`` passed since the last full
        read (and on the first step of this process)."""
        polled = await self._store.meta_int(META_COMMITMENTS_POLLED)
        hotkeys: set[str] = set()
        full = self._owner is None or polled is None or end - polled >= self._poll_blocks
        if full:
            try:
                view = await self._chain.metagraph(self._netuid, end)
            except SubnetNotFound:
                return
            self._owner = view.owner_hotkey
            hotkeys = {n.hotkey for n in view.neurons}
        owner = self._owner_hotkey() or self._owner
        assert owner is not None  # read above when unknown
        hotkeys.add(owner)
        floor = await self._store.meta_int(META_SCAN_FLOOR) or 0
        for hotkey in sorted(hotkeys):
            # the owner is read every step, so its records up to the cursor are in; everyone else's up to the last
            # full read
            known = start - 1 if hotkey == owner else polled
            await self._read_new(hotkey, end, owner, floor, known, times)
        if full:
            await self._store.set_meta(META_COMMITMENTS_POLLED, str(end))

    async def _read_new(self, hotkey: str, end: int, owner: str, floor: int, known: int | None,
                        times: dict[int, int]) -> None:
        """Ingest every commitment ``hotkey`` wrote after its newest ingested one (or from the scan floor), up to
        ``end``, newest first back through the chain's records. A walk the node's pruned state cuts short keeps what
        it read and records the rest, after ``known`` (records up to it are in), as a gap. Raises StateUnavailable
        when not even ``end`` is readable."""
        seen = await self._store.watch_block(hotkey)
        first = floor if seen is None else seen + 1
        records: list[CommitmentView] = []
        at = end
        while at >= first:
            try:
                record = await self._chain.get_commitment(self._netuid, hotkey, block=at)
            except StateUnavailable as exc:
                if not records:
                    raise
                unread_from = first if known is None else max(first, known + 1)
                if unread_from <= at:
                    await self._gap(unread_from, at, f"older commitments of {hotkey}: {exc}")
                break
            if record is None or record.block < first:
                break
            records.append(record)
            at = record.block - 1
        for record in reversed(records):
            await self._ingest_commitment(hotkey, record, owner, times)
        if records:
            await self._store.set_watch_block(hotkey, records[0].block)

    async def _commitments_in(self, start: int, end: int, times: dict[int, int]) -> None:
        """Every commitment any hotkey registered at ``end`` wrote in ``[start, end]`` (reading a gap again)."""
        try:
            view = await self._chain.metagraph(self._netuid, end)
        except SubnetNotFound:
            return
        owner = self._owner_hotkey() or view.owner_hotkey
        for hotkey in sorted({n.hotkey for n in view.neurons} | {owner}):
            for record in await self._chain.commitment_history(self._netuid, hotkey, start, end):
                await self._ingest_commitment(hotkey, record, owner, times)

    async def _ingest_commitment(self, hotkey: str, record: CommitmentView, owner: str,
                                 times: dict[int, int]) -> None:
        if hotkey == owner:
            ledger = parse_commitment_payload(record.data)
            if ledger is not None:
                ts = await self._timestamp(record.block, times)
                await self._store.put_owner_commitments([(ledger[0], ledger[1], record.block, ts)])
                return
        device_set = parse_device_set_payload(record.data)
        if device_set is not None:
            await self._timestamp(record.block, times)
            period, count, root = device_set
            await self._store.put_device_set_commitment(DeviceSetRow(hotkey, record.block, period, count, root, None))
            self.device_sets_seen += 1

    async def _gap(self, start: int, end: int, why: str) -> None:
        """Record blocks ``[start, end]`` as unread (their timestamps come from block bodies, which survive)."""
        gap = await self._store.add_gap(GapRow(start, end, await block_timestamp(self._chain, self._store, start),
                                               await block_timestamp(self._chain, self._store, end)))
        GAPS.inc()
        logger.error("chain state of blocks %d..%d is pruned on this node (%s); recorded gap %d..%d: configure "
                     "chain_archive_endpoints to read it", start, end, why[:200], gap.start, gap.end,
                     extra={"event": "scan_gap"})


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
