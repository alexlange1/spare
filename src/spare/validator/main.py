"""``spare-validator``: run a Spare validator until SIGTERM or SIGINT.

Settings come from the environment (``SPARE_*``, see :class:`spare.config.Settings`). On dev networks with the
sim trust anchors (``SPARE_TRUST_ANCHORS``) the simulation root is pinned by ``SPARE_SIM_ROOT_SPKI_SHA256``;
``--sim-root-spki`` or ``--sim-ca-dir`` (the miner's ``<state>/simca``) override it. The validator refuses the sim
root on any chain whose genesis is Finney's or testnet's.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import signal
import sys
from collections.abc import Sequence
from pathlib import Path

from ..attestation.simca import SimCA
from ..config import Settings, load_settings
from ..obs import setup_logging
from .service import ServiceOptions, ValidatorService, ValidatorStartupError

logger = logging.getLogger(__name__)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="spare-validator", description="Run a Spare validator.")
    parser.add_argument("--sim-root-spki", help="SHA-256 (hex) of the simulation root SPKI to pin (dev only; "
                                                "default: SPARE_SIM_ROOT_SPKI_SHA256)")
    parser.add_argument("--sim-ca-dir", type=Path, help="directory of a Spare sim CA whose root to pin (dev only)")
    parser.add_argument("--text-logs", action="store_true", help="human-readable logs instead of JSON lines")
    parser.add_argument("--log-level", default="INFO")
    return parser.parse_args(argv)


def sim_root_from_args(args: argparse.Namespace) -> str | None:
    """The sim root pin from the CLI, if any (the CA directory must already exist: nothing is created). None leaves
    the pin to ``Settings.sim_root_spki_sha256``."""
    if args.sim_root_spki:
        return str(args.sim_root_spki).strip().lower()
    if args.sim_ca_dir is not None:
        return SimCA.load(args.sim_ca_dir).root_spki_sha256
    return None


async def run_validator(settings: Settings, options: ServiceOptions, stop: asyncio.Event | None = None) -> None:
    """Start, run until ``stop`` (SIGTERM/SIGINT when not given) and shut down cleanly."""
    stop = stop or asyncio.Event()
    loop = asyncio.get_running_loop()
    installed = []
    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, stop.set)
            installed.append(sig)
    service = ValidatorService(settings, options)
    try:
        await service.start()
        await service.run(stop)
    finally:
        await service.close()
        for sig in installed:
            loop.remove_signal_handler(sig)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    settings = load_settings()
    setup_logging("validator", settings.instance, json=not args.text_logs, level=args.log_level.upper())
    try:
        options = ServiceOptions(sim_root_spki_sha256=sim_root_from_args(args))
        asyncio.run(run_validator(settings, options))
    except ValidatorStartupError as exc:
        logger.error("validator refused to start: %s", exc, extra={"event": "startup_refused"})
        return 2
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
