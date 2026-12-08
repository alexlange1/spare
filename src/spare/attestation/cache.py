"""Bounded caches in front of the attestation verifier, shared by the gateway's admission and the validators.

* :class:`IdentityCache` — ``K_id`` verdicts per ``(chain fingerprint, miner hotkey)``. They do not depend on time
  (:func:`~spare.attestation.bundle.verify_identity_chain`), so they are cached in an LRU of fixed size. A miss is
  verified once however many callers ask for it at the same time, and one miner hotkey has at most one uncached
  chain verified at a time (all its sockets together): announcements arrive from remote hosts at any rate, and a
  host that reconnects or floods new chains only queues behind itself.
* :class:`AnchorCache` — anchor block reads (hash and timestamp). Only blocks the caller knows to be final are
  kept, so a reorg can never pin a wrong hash.
* :func:`run_verifier` — runs identity and bundle verification on a small pool of threads of their own, off the
  event loop, so a flood of chains never queues ahead of the process's other thread work.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import os
from collections import OrderedDict
from collections.abc import AsyncIterator, Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import ParamSpec, TypeVar

from ..chain.adapter import ChainAdapter
from .bundle import AnchorBlock, IdentityVerdict, VerifierConfig, verify_identity_chain
from .chain import chain_fingerprint

IDENTITY_CACHE_MAX = 10_000
ANCHOR_CACHE_MAX = 8  # anchors of the previous, current and next attestation period, with room to spare
VERIFIER_THREADS = min(4, os.cpu_count() or 1)

_P = ParamSpec("_P")
_T = TypeVar("_T")


@functools.cache
def _verifier_pool() -> ThreadPoolExecutor:
    return ThreadPoolExecutor(max_workers=VERIFIER_THREADS, thread_name_prefix="spare-attest")


async def run_verifier(fn: Callable[_P, _T], /, *args: _P.args, **kwargs: _P.kwargs) -> _T:
    """``fn(*args, **kwargs)`` on the attestation verifier's own threads (:data:`VERIFIER_THREADS`)."""
    return await asyncio.get_running_loop().run_in_executor(_verifier_pool(), functools.partial(fn, *args, **kwargs))


@dataclass
class _HotkeyTurn:
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    users: int = 0


class IdentityCache:
    """LRU of identity verdicts; :meth:`verdict` verifies a miss off the event loop, once, one per hotkey at a time.

    The per-hotkey locks exist only while a verification of that hotkey waits or runs, and the verifications in
    flight are bounded by the callers (each one awaits its own), so neither map grows beyond them.
    """

    def __init__(self, max_entries: int = IDENTITY_CACHE_MAX) -> None:
        self._max = max_entries
        self._entries: OrderedDict[tuple[str, str], IdentityVerdict] = OrderedDict()
        self._pending: dict[tuple[str, str], asyncio.Task[IdentityVerdict]] = {}
        self._turns: dict[str, _HotkeyTurn] = {}

    def __len__(self) -> int:
        return len(self._entries)

    async def verdict(self, chain_der: Sequence[bytes], *, miner_hotkey: str,
                      config: VerifierConfig) -> IdentityVerdict:
        """The verdict on ``chain_der`` (leaf first) enrolled for ``miner_hotkey``. Never raises for bad input. A
        caller that is cancelled leaves the verification running for the others."""
        key = (chain_fingerprint(chain_der), miner_hotkey)
        cached = self._entries.get(key)
        if cached is not None:
            self._entries.move_to_end(key)
            return cached
        task = self._pending.get(key)
        if task is None:
            task = asyncio.create_task(self._verify(key, list(chain_der), miner_hotkey, config))
            self._pending[key] = task
            task.add_done_callback(functools.partial(self._settled, key))
        return await asyncio.shield(task)

    async def _verify(self, key: tuple[str, str], chain_der: list[bytes], miner_hotkey: str,
                      config: VerifierConfig) -> IdentityVerdict:
        async with self._turn(miner_hotkey):
            verdict = await run_verifier(verify_identity_chain, chain_der, miner_hotkey=miner_hotkey, config=config)
        self._entries[key] = verdict
        while len(self._entries) > self._max:
            self._entries.popitem(last=False)
        return verdict

    def _settled(self, key: tuple[str, str], task: asyncio.Task[IdentityVerdict]) -> None:
        if self._pending.get(key) is task:
            del self._pending[key]
        if not task.cancelled():
            task.exception()  # retrieved: the callers that still wait got it

    @contextlib.asynccontextmanager
    async def _turn(self, miner_hotkey: str) -> AsyncIterator[None]:
        """Hold ``miner_hotkey``'s turn: one uncached verification per hotkey at a time."""
        turn = self._turns.setdefault(miner_hotkey, _HotkeyTurn())
        turn.users += 1
        try:
            async with turn.lock:
                yield
        finally:
            turn.users -= 1
            if not turn.users:
                del self._turns[miner_hotkey]


class AnchorCache:
    """Anchor block reads; a read is kept only when the caller says the block is final."""

    def __init__(self, chain: ChainAdapter, max_entries: int = ANCHOR_CACHE_MAX) -> None:
        self._chain = chain
        self._max = max_entries
        self._entries: OrderedDict[int, AnchorBlock] = OrderedDict()

    async def anchor(self, block: int, *, final: bool) -> AnchorBlock:
        """Hash and timestamp of ``block``. Raises :class:`~spare.chain.adapter.ChainError` from the reads."""
        cached = self._entries.get(block)
        if cached is not None:
            return cached
        block_hash = await self._chain.block_hash(block)
        timestamp = datetime.fromtimestamp(await self._chain.block_timestamp_ms(block) / 1000, UTC)
        anchor = AnchorBlock(number=block, block_hash=block_hash, timestamp=timestamp)
        if final:
            self._entries[block] = anchor
            while len(self._entries) > self._max:
                self._entries.popitem(last=False)
        return anchor
