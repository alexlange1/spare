from __future__ import annotations

import pytest

from spare.chain.fake import FakeChain

from .helpers import Net, build_net


@pytest.fixture
async def chain() -> FakeChain:
    fake = FakeChain()
    await fake.connect()
    yield fake
    await fake.close()


@pytest.fixture
async def net(chain: FakeChain) -> Net:
    return await build_net(chain)
