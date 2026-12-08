"""Regression (localnet integration): a validator on a pruning node still scores.

On a subtensor localnet (state kept for about 256 blocks) the emission snapshot at the scoring window's start
block is gone after a few demo periods; the round must go on with the earliest stored snapshot instead of failing
every time.
"""

from __future__ import annotations

from spare.chain.adapter import StateUnavailable
from spare.validator.service import ValidatorService

from .helpers import World


async def test_scoring_round_survives_a_pruned_window_start(world: World, service: ValidatorService) -> None:
    for _ in range(16):  # 16 s of chain time, 5 blocks per second
        world.clock.offset_ms += 1000
        await world.chain.mine(5)
    await service.watcher.scan_to_head()
    await world.chain.set_state_pruning(20)
    window = await service.runner.window()
    assert window is not None
    try:
        await world.chain.emission_snapshot(world.netuid, window.start_block)
    except StateUnavailable:
        pass
    else:
        raise AssertionError("the window start should be pruned in this test")
    result = await service.runner.score_round()
    assert result is not None and result.window == window
    assert result.inputs.miner_emission_rao > 0
