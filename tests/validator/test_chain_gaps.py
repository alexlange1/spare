"""The chain scan on a node that prunes state (ROB-5) and its cost once caught up (ROB-18).

A validator that cannot read a range of blocks records it as a gap instead of skipping it silently: it still stores
every hotkey's newest commitment, it is not ready while the gap is open, it judges the periods whose commitments may
lie in the gap ``unknown`` rather than blaming the gateway, and it reads the gap again once an archive serves it. Once
caught up, one scan step reads the owner's commitment, and every other hotkey's only every few blocks, without losing
any record written in between.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

import pytest

from spare.protocol.ledger import commitment_payload
from spare.protocol.status import PeriodVerdict
from spare.validator.chainwatch import commitment_poll_blocks
from spare.validator.service import ValidatorService

from .helpers import World


async def test_a_pruned_gap_keeps_the_newest_commitment_and_is_read_again(world: World,
                                                                          service: ValidatorService) -> None:
    await world.advance(5)
    await service.watcher.scan_to_head()
    await service.ledger.check_once()
    for _ in range(6):  # the validator is down while the gateway commits six more periods
        await world.advance(world.settings.timing.ledger_period_s)
        await world.chain.mine(20)
    owner = world.owner.hotkey_ss58
    on_chain = await world.chain.commitment_history(world.netuid, owner, 0, await world.chain.current_block())
    await world.chain.set_state_pruning(30)  # the node keeps 30 blocks of state, no archive

    await service.watcher.scan_to_head()
    stored = {block for _, _, block, _ in await service.store.owner_commitments()}
    assert on_chain[-1].block in stored  # the newest record is read where the node still has it
    lost = [c for c in on_chain if c.block not in stored]
    assert lost  # older ones are gone with the node's state...
    (gap,) = await service.store.scan_gaps()
    assert all(gap.start <= c.block <= gap.end for c in lost)  # ...and the blocks they were in are recorded
    assert (await service.ready())["chain_history"] is False
    verdicts = await service.ledger.check_once()
    lost_periods = [int(c.data.split("|")[1]) for c in lost]
    # nobody is blamed for them: unknown, or good where a later commitment that was read covers them in time
    assert {verdicts[p] for p in lost_periods} <= {PeriodVerdict.UNKNOWN, PeriodVerdict.GOOD}
    assert PeriodVerdict.UNKNOWN in {verdicts[p] for p in lost_periods}
    assert verdicts[int(on_chain[-1].data.split("|")[1])] is PeriodVerdict.GOOD

    await world.chain.set_state_pruning(None)  # an archive serves the old state now
    while await service.watcher.retry_gap():
        pass
    assert await service.store.scan_gaps() == []
    assert (await service.ready())["chain_history"] is True
    assert {block for _, _, block, _ in await service.store.owner_commitments()} >= {c.block for c in on_chain}
    verdicts = await service.ledger.check_once()
    assert {verdicts[p] for p in lost_periods} == {PeriodVerdict.GOOD}


async def test_an_unreadable_gap_stays_recorded(world: World, service: ValidatorService) -> None:
    await service.watcher.scan_to_head()
    await world.chain.mine(80)
    await world.chain.set_state_pruning(20)
    await service.watcher.scan_to_head()
    (gap,) = await service.store.scan_gaps()
    assert not await service.watcher.retry_gap()
    assert await service.store.scan_gaps() == [gap]


async def test_a_caught_up_scan_reads_every_hotkey_only_every_few_blocks(world: World, service: ValidatorService,
                                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    miners = [await world.add_miner(i, []) for i in range(1, 41)]
    hotkeys = len((await world.chain.metagraph(world.netuid)).neurons)
    await service.watcher.scan_to_head()
    calls: Counter[str] = Counter()
    for name in ("get_commitment", "metagraph"):
        original = getattr(world.chain, name)

        async def counted(*args: Any, _name: str = name, _original: Any = original, **kwargs: Any) -> Any:
            calls[_name] += 1
            return await _original(*args, **kwargs)

        monkeypatch.setattr(world.chain, name, counted)
    poll = commitment_poll_blocks(world.apb)
    period = await world.current_attest_period()
    sd1 = (await world.chain.current_block(), 0)
    steps = 2 * poll + 1
    for step in range(steps):
        if step in (3, 9):  # one miner commits twice between two reads of everyone
            await world.commit_device_set(miners[0], period, ["aa" * 32] if step == 3 else ["bb" * 32])
        if step == 5:
            await world.chain.commit(world.netuid, commitment_payload(99_999, "cd" * 32), world.owner)
        await world.chain.mine(3 if step == 5 else 1)  # 3: past the finality lag
        await service.watcher.scan_once()
        if step == 5:  # the owner's commitment is read at the very step that finalized it
            assert 99_999 in {period for period, *_ in await service.store.owner_commitments()}
    full_reads = steps // poll + 1
    assert calls["metagraph"] <= full_reads
    assert calls["get_commitment"] <= steps + full_reads * hotkeys + 4  # not steps x hotkeys
    rows = [r for r in await service.store.device_set_commitments() if r.miner_hotkey == miners[0].hotkey]
    assert len(rows) == 2 and all(r.block > sd1[0] for r in rows)  # nothing written between two reads is lost
