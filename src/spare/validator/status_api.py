"""The validator's HTTP surface (docs/ARCHITECTURE.md §15): ``WS /v1/probe``, ``GET /v1/status``, the hidden-job
check page ``GET /c/{token}`` and ops routes.

All of it is served together on ``ValidatorConfig.listen``. ``/v1/status`` is read-only and public: it carries
device verdicts by ``device_pub`` (never serials or ``device_id``), period verdicts and per-miner scores.
"""

from __future__ import annotations

import contextlib
from collections.abc import Awaitable, Callable, Generator

import uvicorn
from fastapi import APIRouter, FastAPI
from fastapi.responses import JSONResponse
from pydantic import SecretStr

from ..net.btauth import AsyncAllowed, NonceStore
from ..obs import MetricsRegistry, Readiness, ops_router
from ..protocol.status import ValidatorStatus
from .check_page import CheckPages, check_page_router
from .probe_server import ProbeHub, probe_router

StatusProvider = Callable[[], Awaitable[ValidatorStatus]]


def status_router(status: StatusProvider) -> APIRouter:
    """``GET /v1/status`` as :class:`~spare.protocol.status.ValidatorStatus`."""
    router = APIRouter()

    @router.get("/v1/status", response_model=ValidatorStatus)
    async def get_status() -> JSONResponse:
        document = await status()
        return JSONResponse(document.model_dump(mode="json"))

    return router


def create_app(hub: ProbeHub, *, self_hotkey: str, allowed: AsyncAllowed, status: StatusProvider,
               ready: Readiness, check_pages: CheckPages, nonce_store: NonceStore | None = None,
               registry: MetricsRegistry | None = None, metrics_token: SecretStr | None = None) -> FastAPI:
    """The validator's FastAPI app: probe link, status, check pages and ops routes (``/metrics``: loopback clients
    only unless ``metrics_token`` is set)."""
    app = FastAPI(title="Spare validator", docs_url=None, redoc_url=None, openapi_url=None)
    app.include_router(probe_router(hub, self_hotkey=self_hotkey, allowed=allowed, nonce_store=nonce_store))
    app.include_router(status_router(status))
    app.include_router(check_page_router(check_pages))
    app.include_router(ops_router(ready=ready, registry=registry, metrics_token=metrics_token))
    return app


class EmbeddedServer(uvicorn.Server):
    """A uvicorn server that leaves signal handling to the validator process (clean shutdown on SIGTERM)."""

    @contextlib.contextmanager
    def capture_signals(self) -> Generator[None, None, None]:
        yield


def parse_listen(listen: str) -> tuple[str, int]:
    """``host:port`` (``[v6]:port`` allowed) to ``(host, port)``."""
    host, sep, port = listen.rpartition(":")
    if not sep or not port.isdigit():
        raise ValueError(f"listen address {listen!r} is not host:port")
    return host.strip("[]") or "127.0.0.1", int(port)
