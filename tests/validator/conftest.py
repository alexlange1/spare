from __future__ import annotations

import contextlib
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from spare.validator.service import ValidatorService

from .helpers import World, build_world, validator_service


@pytest.fixture
async def world(tmp_path: Path) -> AsyncIterator[World]:
    w = await build_world(tmp_path)
    try:
        yield w
    finally:
        await w.gateway.aclose()
        for miner in w.miners:
            if miner.host is not None:
                await miner.host.close()
            for phone in miner.phones:
                with contextlib.suppress(Exception):
                    await phone.close()
                with contextlib.suppress(Exception):
                    await phone.agent.aclose()


@pytest.fixture
async def service(world: World, tmp_path: Path) -> AsyncIterator[ValidatorService]:
    svc = validator_service(world, tmp_path / "validator")
    await svc.start()
    try:
        yield svc
    finally:
        await svc.close()
