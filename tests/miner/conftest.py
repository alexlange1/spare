"""Fixtures for the miner host tests: an auto-mining fake chain, a fake gateway hub and fake validators."""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest

from spare.chain.fake import FakeChain

from .helpers import VALIDATOR_A, VALIDATOR_B, FakeGateway, FakeValidator, bootstrap_chain


@pytest.fixture
async def net() -> AsyncIterator[tuple[FakeChain, int]]:
    chain, netuid = await bootstrap_chain()
    try:
        yield chain, netuid
    finally:
        await chain.close()


@pytest.fixture
async def gateway(net: tuple[FakeChain, int]) -> AsyncIterator[FakeGateway]:
    gw = FakeGateway(netuid=net[1])
    await gw.start()
    try:
        yield gw
    finally:
        await gw.stop()


@pytest.fixture
async def validators(net: tuple[FakeChain, int]) -> AsyncIterator[tuple[FakeValidator, FakeValidator]]:
    a, b = FakeValidator(VALIDATOR_A, netuid=net[1]), FakeValidator(VALIDATOR_B, netuid=net[1])
    await a.start()
    await b.start()
    try:
        yield a, b
    finally:
        await a.stop()
        await b.stop()
