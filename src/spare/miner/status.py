"""Local status server of a miner host (``MinerConfig.status_listen``, docs/ARCHITECTURE.md §15).

``GET /healthz`` (alive), ``GET /readyz`` (chain reachable, hub connected, at least one phone enrolled),
``GET /metrics`` (Prometheus text; loopback clients only unless ``MinerConfig.metrics_token`` is set) and
``GET /v1/status`` (phones, links, leases). Nothing here is secret: phones are named by a local label and their
public ``device_pub``, never by serial or transport id.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import SecretStr

from ..obs import MetricsRegistry, Readiness, ops_router


def create_status_app(*, status: Callable[[], Awaitable[Mapping[str, Any]]], ready: Readiness,
                      registry: MetricsRegistry, metrics_token: SecretStr | None = None) -> FastAPI:
    """The status app; ``status`` returns the JSON body of ``/v1/status``."""
    app = FastAPI(title="Spare miner host status", docs_url=None, redoc_url=None, openapi_url=None)
    app.include_router(ops_router(ready=ready, registry=registry, metrics_token=metrics_token))

    @app.get("/v1/status")
    async def get_status() -> JSONResponse:
        return JSONResponse(dict(await status()))

    return app
