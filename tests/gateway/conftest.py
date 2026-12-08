from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from .env import Env, EnvFactory


@pytest.fixture
async def make_env(tmp_path: Path) -> AsyncIterator[EnvFactory]:
    envs: list[Env] = []

    async def factory(**kwargs: Any) -> Env:
        env = await Env.create(tmp_path, **kwargs)
        envs.append(env)
        return env

    yield factory
    for env in envs:
        await env.close()


@pytest.fixture
async def env(make_env: EnvFactory) -> Env:
    return await make_env()
