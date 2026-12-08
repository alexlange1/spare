"""INC-SEC-2: no uvicorn server of any component negotiates permessage-deflate (a deflated message inflates up to the
size limit, about a thousand times what crossed the wire, before anyone can check it)."""

from __future__ import annotations

import uvicorn
from fastapi import FastAPI

from spare.gateway.main import WS_SETTINGS
from spare.miner.asgi import AsgiServer
from spare.protocol.hub import MAX_HELLO_BYTES, MAX_HOST_MESSAGE_BYTES
from spare.validator.service import uvicorn_config


def test_no_component_serves_compressed_websockets() -> None:
    gateway = uvicorn.Config(FastAPI(), **WS_SETTINGS)
    validator = uvicorn_config(FastAPI(), "127.0.0.1", 0)
    miner = AsgiServer(FastAPI(), "127.0.0.1:0", name="status")._server.config  # noqa: SLF001
    assert not gateway.ws_per_message_deflate and not validator.ws_per_message_deflate
    assert not miner.ws_per_message_deflate
    assert max(MAX_HELLO_BYTES, MAX_HOST_MESSAGE_BYTES) < gateway.ws_max_size < 8 * 1024 * 1024
