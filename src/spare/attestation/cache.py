"""Bounded caches in front of the attestation verifier, shared by the gateway's admission and the validators.

* :class:`IdentityCache` — ``K_id`` verdicts per ``(chain fingerprint, miner hotkey)``. They do not depend on time
  (:func:`~spare.attestation.bundle.verify_identity_chain`), so they are cached in an LRU of fixed size. A miss is
  verified in a worker thread: announcements and bundles arrive from remote hosts at any rate, and the signature
  checks must not block the event loop.
* :class:`AnchorCache` — anchor block reads (hash and timestamp). Only blocks the caller knows to be final are
  kept, so a reorg can never pin a wrong hash.
"""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from collections.abc import Sequence
from datetime import UTC, datetime

from ..chain.adapter import ChainAdapter
from .bundle import AnchorBlock, IdentityVerdict, VerifierConfig, verify_identity_chain
from .chain import chain_fingerprint

IDENTITY_CACHE_MAX = 10_000
ANCHOR_CACHE_MAX = 8  # anchors of the previous, current and next attestation period, with room to spare


class IdentityCache:
    """LRU of identity verdicts; :meth:`verdict` verifies a miss off the event loop."""

    def __init__(self, max_entries: int = IDENTITY_CACHE_MAX) -> None:
        self._max = max_entries
        self._entries: OrderedDict[tuple[str, str], IdentityVerdict] = OrderedDict()

    def __len__(self) -> int:
        return len(self._entries)

    async def verdict(self, chain_der: Sequence[bytes], *, miner_hotkey: str,
                      config: VerifierConfig) -> IdentityVerdict:
        """The verdict on ``chain_der`` (leaf first) enrolled for ``miner_hotkey``. Never raises for bad input."""
        key = (chain_fingerprint(chain_der), miner_hotkey)
        verdict = self._entries.get(key)
        if verdict is None:
            verdict = await asyncio.to_thread(verify_identity_chain, chain_der, miner_hotkey=miner_hotkey,
                                              config=config)
            self._entries[key] = verdict
        self._entries.move_to_end(key)
        while len(self._entries) > self._max:
            self._entries.popitem(last=False)
        return verdict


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
