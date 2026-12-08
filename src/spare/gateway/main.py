"""``spare-gateway``: run the owner gateway (settings from the environment / ``.env``, plus CLI overrides)."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from collections.abc import Sequence
from pathlib import Path

import uvicorn

from ..attestation.simca import SimCA
from ..chain import chain_from_settings
from ..config import Network, Profile, Settings, load_settings
from ..obs import setup_logging
from .app import create_app
from .keys import GatewayConfigError

log = logging.getLogger(__name__)

SIM_ROOT_ENV = "SPARE_SIM_ROOT_SPKI_SHA256"


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="spare-gateway", description="Spare owner gateway (REST, MCP, hub, ledger).")
    parser.add_argument("--profile", choices=[p.value for p in Profile], help="timing profile (default from env)")
    parser.add_argument("--network", choices=[n.value for n in Network], help="network (default from env)")
    parser.add_argument("--listen", help="host:port to bind (default: settings.gateway.listen)")
    parser.add_argument("--sim-ca-dir", type=Path, help="dev only: trust this simulation CA's root")
    parser.add_argument("--sim-root-spki", help=f"dev only: SPKI SHA-256 of the simulation root (or ${SIM_ROOT_ENV})")
    parser.add_argument("--trust-file", type=Path, help="owner-signed trust message (required off dev networks)")
    parser.add_argument("--text-logs", action="store_true", help="human-readable logs instead of JSON lines")
    return parser.parse_args(argv)


def build_settings(args: argparse.Namespace) -> Settings:
    overrides: dict[str, object] = {}
    if args.profile:
        overrides["profile"] = Profile(args.profile)
    if args.network:
        overrides["network"] = Network(args.network)
    settings = load_settings(**overrides)
    if args.listen:
        settings = settings.model_copy(update={"gateway": settings.gateway.model_copy(update={"listen": args.listen})})
    return settings


def split_listen(listen: str) -> tuple[str, int]:
    host, _, port = listen.rpartition(":")
    if not host or not port.isdigit():
        raise ValueError(f"--listen must be host:port, not {listen!r}")
    return host.strip("[]"), int(port)


def sim_root(args: argparse.Namespace) -> str | None:
    if args.sim_ca_dir is not None:
        return SimCA.load(args.sim_ca_dir).root_spki_sha256
    return args.sim_root_spki or os.environ.get(SIM_ROOT_ENV) or None


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        settings = build_settings(args)
    except ValueError as exc:
        print(f"spare-gateway: invalid settings: {exc}", file=sys.stderr)
        return 2
    setup_logging("gateway", settings.instance, json=not args.text_logs)
    try:
        host, port = split_listen(settings.gateway.listen)
        app = create_app(settings, chain_from_settings(settings), sim_root_spki_sha256=sim_root(args),
                         trust_file=args.trust_file)
    except (GatewayConfigError, ValueError, OSError) as exc:
        log.error("gateway cannot start: %s", exc, extra={"event": "startup_failed"})
        return 2
    config = uvicorn.Config(app, host=host, port=port, proxy_headers=True, log_config=None, lifespan="on",
                            ws_max_size=8 * 1024 * 1024)
    uvicorn.Server(config).run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
