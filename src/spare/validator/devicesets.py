"""Device-set commitments (``sd1|<attest_period>|<count>|<root>``) and the keeper runs built on them (§6 Dedupe).

The chain watcher stores every ``sd1`` commitment a miner hotkey writes. This module reproduces each
commitment's root from the bundles the miner pushed for that attestation period: the RFC 6962 root over the
sorted ``device_pub`` strings. Only reproduced commitments are passed to the scorer, which picks the keeper of a
duplicated ``device_id`` by the longest unbroken run of commitments containing it.

A miner commits the phones attested so far and goes on attesting: a phone that joins, comes back or is retried
later in the period pushes its bundle after the commitment. So a commitment that names fewer phones than the miner
pushed bundles for is also tried against the bundles that had arrived by its block time (the first arrival per
phone on this validator's clock, against the chain's): a later bundle never breaks a commitment that landed.

A commitment counts only if it was written during the attestation period it names (block within
``[P × attest_period_blocks, (P+1) × attest_period_blocks)``): a miner cannot lengthen its run by committing
for past periods afterwards. Bundles are taken for two periods back at most, so a commitment that has not reproduced
by then never will: only the unresolved commitments of the last :data:`RESOLVABLE_PERIODS` periods are tried again.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable

from ..crypto.merkle import MerkleError, sorted_ascii_root
from ..scoring.dedupe import RunInfo, commitment_run
from ..scoring.inputs import DeviceRecord, DeviceSetCommit
from .store import DeviceSetRow, ValidatorStore

logger = logging.getLogger(__name__)

RESOLVABLE_PERIODS = 3  # the current and the two previous attestation periods still take bundles


def written_in_period(row: DeviceSetRow, attest_period_blocks: int) -> bool:
    """True if the commitment's block lies inside the attestation period it names."""
    return row.block // attest_period_blocks == row.attest_period


def reproduces(row: DeviceSetRow, device_pubs: frozenset[str]) -> bool:
    """True if ``device_pubs`` is exactly the set the commitment's count and root describe."""
    if len(device_pubs) != row.count:
        return False
    try:
        return sorted_ascii_root(device_pubs) == row.root
    except MerkleError:
        return False


class DeviceSetResolver:
    """Resolves stored ``sd1`` commitments to device sets and hands them to the scorer."""

    def __init__(self, store: ValidatorStore, *, attest_period_blocks: int) -> None:
        self._store = store
        self._apb = attest_period_blocks

    async def resolve_pending(self, current_attest_period: int) -> int:
        """Try every unresolved commitment of the last :data:`RESOLVABLE_PERIODS` attestation periods against the
        bundles stored so far. Returns how many resolved."""
        resolved = 0
        min_period = current_attest_period - RESOLVABLE_PERIODS + 1
        for row in await self._store.device_set_commitments(unresolved_only=True, min_period=min_period):
            if not written_in_period(row, self._apb):
                continue
            device_pubs = await self._device_set(row)
            if device_pubs is not None:
                await self._store.resolve_device_set(row.miner_hotkey, row.block, device_pubs)
                resolved += 1
                logger.info("device-set commitment reproduced", extra={
                    "event": "device_set_resolved", "miner_hotkey": row.miner_hotkey,
                    "period": row.attest_period, "count": row.count})
        return resolved

    async def _device_set(self, row: DeviceSetRow) -> frozenset[str] | None:
        """The device set ``row`` commits to, or None while the stored bundles do not reproduce it. Tried in order:
        every bundle the miner pushed for the period, then only the verified ones; with more bundles than the
        commitment names, the same two among the bundles that had arrived by the commitment's block time."""
        pushed = await self._store.pushed_device_pubs(row.miner_hotkey, row.attest_period)
        verified = await self._store.verified_device_pubs(row.miner_hotkey, row.attest_period)
        candidates = [pushed, verified]
        landed_ms = await self._store.block_time(row.block) if len(pushed) > row.count else None
        if landed_ms is not None:
            early = await self._store.pushed_device_pubs(row.miner_hotkey, row.attest_period, until_ms=landed_ms)
            candidates += [early, early & verified]
        return next((c for c in candidates if reproduces(row, c)), None)

    async def commits(self, *, up_to_block: int | None = None) -> tuple[DeviceSetCommit, ...]:
        """Reproduced commitments written inside their period (and at or before ``up_to_block``)."""
        out = []
        for row in await self._store.device_set_commitments():
            if row.device_pubs is None or not written_in_period(row, self._apb):
                continue
            if up_to_block is not None and row.block > up_to_block:
                continue
            out.append(DeviceSetCommit(row.miner_hotkey, row.attest_period, row.block, row.device_pubs))
        return tuple(out)


def device_runs(devices: Iterable[DeviceRecord], commits: Iterable[DeviceSetCommit],
                current_attest_period: int) -> dict[str, RunInfo]:
    """Each device's unbroken commitment run ending now (the dedupe keeper's first criterion)."""
    index: dict[tuple[str, int, str], int] = {}
    for c in commits:
        for pub in c.device_pubs:
            key = (c.miner_hotkey, c.attest_period, pub)
            index[key] = min(c.block, index.get(key, c.block))
    return {d.device_pub: commitment_run(d, index, current_attest_period) for d in devices}
