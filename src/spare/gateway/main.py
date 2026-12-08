"""``spare-gateway``: run the owner gateway (settings from the environment / ``.env``, plus CLI overrides).

Every CLI option overrides a setting: ``--profile``/``--network`` (``SPARE_PROFILE``/``SPARE_NETWORK``),
``--listen`` (``SPARE_GATEWAY__LISTEN``), ``--trust-file`` (``SPARE_GATEWAY__TRUST_FILE``) and ``--sim-ca-dir`` or
``--sim-root-spki`` (``SPARE_SIM_ROOT_SPKI_SHA256``, dev networks only).
"""

from __future__ import annotations

import argparse
import logging
import socket
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import uvicorn

from ..attestation.simca import SimCA, SimCAError
from ..chain import chain_from_settings
from ..config import Network, Profile, Settings, load_settings
from ..obs import setup_logging
from ..protocol.hub import MAX_HELLO_BYTES, MAX_HOST_MESSAGE_BYTES
from .app import begin_shutdown, create_app
from .keys import GatewayConfigError

log = logging.getLogger(__name__)

WS_SETTINGS: dict[str, Any] = {
    "ws_max_size": max(MAX_HELLO_BYTES, MAX_HOST_MESSAGE_BYTES) + 64 * 1024,
    "ws_per_message_deflate": False,
}
"""uvicorn's WebSocket settings: no message larger than the hub protocol's largest (a little slack, so the hub's own
check names the violation), and no permessage-deflate: a compressed message is inflated up to the size limit before
anyone can look at it, a thousand times what crossed the wire."""


class GatewayServer(uvicorn.Server):
    """uvicorn's server, but it calls ``before_shutdown`` before it closes any socket.

    On SIGTERM uvicorn closes every connection, the hub's host sockets included, and runs the lifespan shutdown only
    afterwards; the gateway must know it is stopping first, or each lease still provisioning would end as its phone's
    failure (``begin_shutdown``). A host can close its own socket with any code, so the gateway never infers a
    shutdown from one."""

    def __init__(self, config: uvicorn.Config, *, before_shutdown: Callable[[], None]) -> None:
        super().__init__(config)
        self._before_shutdown = before_shutdown

    async def shutdown(self, sockets: list[socket.socket] | None = None) -> None:
        self._before_shutdown()
        await super().shutdown(sockets)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="spare-gateway", description="Spare owner gateway (REST, MCP, hub, ledger).")
    parser.add_argument("--profile", choices=[p.value for p in Profile],
                        help="timing profile (default: SPARE_PROFILE, else the network's)")
    parser.add_argument("--network", choices=[n.value for n in Network], help="network (default from env)")
    parser.add_argument("--listen", help="host:port to bind (default: settings.gateway.listen)")
    parser.add_argument("--sim-ca-dir", type=Path, help="dev only: trust this simulation CA's root")
    parser.add_argument("--sim-root-spki",
                        help="dev only: SPKI SHA-256 of the simulation root (default: SPARE_SIM_ROOT_SPKI_SHA256)")
    parser.add_argument("--trust-file", type=Path,
                        help="owner-signed trust message, required off dev networks (default: "
                             "SPARE_GATEWAY__TRUST_FILE)")
    parser.add_argument("--text-logs", action="store_true", help="human-readable logs instead of JSON lines")
    return parser.parse_args(argv)


def build_settings(args: argparse.Namespace) -> Settings:
    """Settings from the environment with the CLI overrides applied.

    Raises:
        ValueError: invalid settings. SimCAError: ``--sim-ca-dir`` holds no readable sim CA.
    """
    overrides: dict[str, object] = {}
    if args.profile:
        overrides["profile"] = Profile(args.profile)
    if args.network:
        overrides["network"] = Network(args.network)
    pin = sim_root(args)
    if pin is not None:
        overrides["sim_root_spki_sha256"] = pin
    settings = load_settings(**overrides)
    gateway: dict[str, object] = {}
    if args.listen:
        gateway["listen"] = args.listen
    if args.trust_file is not None:
        gateway["trust_file"] = args.trust_file
    if gateway:
        settings = settings.model_copy(update={"gateway": settings.gateway.model_copy(update=gateway)})
    return settings


def split_listen(listen: str) -> tuple[str, int]:
    host, _, port = listen.rpartition(":")
    if not host or not port.isdigit():
        raise ValueError(f"--listen must be host:port, not {listen!r}")
    return host.strip("[]"), int(port)


def sim_root(args: argparse.Namespace) -> str | None:
    """The sim root pin given on the CLI (``--sim-ca-dir`` wins over ``--sim-root-spki``), or None."""
    if args.sim_ca_dir is not None:
        return SimCA.load(args.sim_ca_dir).root_spki_sha256
    if args.sim_root_spki:
        return str(args.sim_root_spki).strip().lower()
    return None


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        settings = build_settings(args)
    except (ValueError, SimCAError) as exc:
        print(f"spare-gateway: invalid settings: {exc}", file=sys.stderr)
        return 2
    setup_logging("gateway", settings.instance, json=not args.text_logs)
    try:
        host, port = split_listen(settings.gateway.listen)
        app = create_app(settings, chain_from_settings(settings))
    except (GatewayConfigError, ValueError, OSError) as exc:
        log.error("gateway cannot start: %s", exc, extra={"event": "startup_failed"})
        return 2
    config = uvicorn.Config(app, host=host, port=port, proxy_headers=True, log_config=None, lifespan="on",
                            **WS_SETTINGS)
    GatewayServer(config, before_shutdown=lambda: begin_shutdown(app)).run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
