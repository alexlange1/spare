"""Run a FastAPI app with uvicorn inside the host's event loop (status and public endpoints).

The host owns signal handling (SIGTERM ends the whole host cleanly), so the embedded uvicorn server must not
install its own handlers.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Generator

import uvicorn
from fastapi import FastAPI

log = logging.getLogger(__name__)


def split_listen(listen: str) -> tuple[str, int]:
    """``host:port`` or ``[v6]:port`` -> ``(host, port)``."""
    host, sep, port = listen.rpartition(":")
    if not sep or not port.isdigit() or not host:
        raise ValueError(f"listen address {listen!r} is not host:port")
    port_n = int(port)
    if not 0 <= port_n <= 65535:
        raise ValueError(f"invalid port in {listen!r}")
    return host.strip("[]"), port_n


class _Server(uvicorn.Server):
    @contextlib.contextmanager
    def capture_signals(self) -> Generator[None, None, None]:
        yield


class AsgiServer:
    """A uvicorn server running as a task of the current loop."""

    def __init__(self, app: FastAPI, listen: str, *, name: str) -> None:
        host, port = split_listen(listen)
        config = uvicorn.Config(app, host=host, port=port, lifespan="off", log_config=None, access_log=False,
                                ws="none", ws_per_message_deflate=False)
        self._server = _Server(config)
        self._task: asyncio.Task[None] | None = None
        self._name = name

    @property
    def port(self) -> int:
        """The bound port (useful with port 0)."""
        servers = getattr(self._server, "servers", [])
        for server in servers:
            for sock in server.sockets:
                return int(sock.getsockname()[1])
        raise RuntimeError(f"{self._name} server is not listening")

    async def start(self, timeout_s: float = 10.0) -> None:
        self._task = asyncio.create_task(self._serve(), name=f"{self._name}-server")
        async with asyncio.timeout(timeout_s):
            while not self._server.started:
                if self._task.done():
                    self._task.result()  # raises the startup error
                    raise RuntimeError(f"{self._name} server stopped during startup")
                await asyncio.sleep(0.01)
        log.info("%s server listening on port %d", self._name, self.port, extra={"event": "server_started"})

    async def _serve(self) -> None:
        try:
            await self._server.serve()
        except SystemExit:  # uvicorn exits the process when it cannot bind; turn that into an error
            raise RuntimeError(f"{self._name} server could not start (address in use?)") from None

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is None:
            return
        self._server.should_exit = True
        try:
            async with asyncio.timeout(5.0):
                await task
        except TimeoutError:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
