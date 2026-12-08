"""``spare-miner``: run a miner host from :class:`~spare.config.Settings` until SIGTERM / SIGINT.

Settings come from ``SPARE_*`` environment variables (and ``.env``), e.g.::

    SPARE_NETWORK=mock SPARE_CHAIN_ENDPOINT=http://127.0.0.1:8790 SPARE_PROFILE=demo \\
    SPARE_MINER__KEY__DEV_URI=//Spare/Miner/1 \\
    SPARE_MINER__SIM_PHONES='[{"index": 0}, {"index": 1}]' spare-miner

Validators to dial besides those found on the metagraph: ``SPARE_MINER__VALIDATORS='{"<hotkey>": "<url>"}'``
(``ws(s)://``, ``http(s)://`` or ``host:port``), extended on the CLI with ``--validator <hotkey>=<url>``;
``--no-discover`` (``SPARE_MINER__DISCOVER_VALIDATORS=false``) dials only those.

An adb phone's identity is pinned the first time it enrolls; ``--reenroll adb:<serial>`` (repeatable) accepts the
identity it reports at this start instead, e.g. after a factory reset gave it a new ``K_id``.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import signal
from collections.abc import Sequence
from pathlib import Path

from ..chain import chain_from_settings
from ..chain.keys import KeyBundle, bundle_from_spec
from ..config import KeySpec, NetworkMismatch, Settings, load_settings
from ..obs import setup_logging
from ..phones.adb import AdbPhone, AdbPhoneTimeouts
from ..phones.sim import SimPhoneTimeouts, build_sim_phones
from ..phones.transport import PhoneTransport
from ..protocol.devices import HostInfo
from .host import HostOptions, MinerHost

log = logging.getLogger(__name__)

ADB_PREFIX = "adb:"
PHONES_DIR = "phones"


class ConfigError(ValueError):
    """The settings cannot run a miner host (the message names the setting)."""


def load_signer(spec: KeySpec | None, settings: Settings) -> KeyBundle:
    """The miner hotkey bundle from ``MinerConfig.key`` (:func:`~spare.chain.keys.bundle_from_spec`: a dev URI on
    mock/local, or an on-disk wallet whose coldkey stays locked). Never prints key material."""
    if spec is None:
        raise ConfigError("miner.key is required (dev_uri on mock/local, or wallet + hotkey)")
    return bundle_from_spec(spec, settings)


def build_transports(settings: Settings, state_dir: Path) -> list[PhoneTransport]:
    """``adb:<serial>`` phones and, on dev networks, simulated phones (keys under ``state_dir/phones``)."""
    timing = settings.timing
    miner = settings.miner
    transports: list[PhoneTransport] = []
    for entry in miner.phones:
        if not entry.startswith(ADB_PREFIX) or len(entry) == len(ADB_PREFIX):
            raise ConfigError("miner.phones entries must look like adb:<serial>")
        transports.append(AdbPhone(entry[len(ADB_PREFIX):], adb_path=miner.adb_path,
                                   timeouts=AdbPhoneTimeouts(action_s=timing.action_timeout_s)))
    if miner.sim_phones:
        if not settings.is_dev_network:
            raise ConfigError("simulated phones are only allowed on mock/local networks")
        transports.extend(build_sim_phones(miner.sim_phones, state_dir / PHONES_DIR,
                                           timeouts=SimPhoneTimeouts(action_s=timing.action_timeout_s)))
    if not transports:
        raise ConfigError("no phones configured (miner.phones or miner.sim_phones)")
    return transports


def parse_validators(items: Sequence[str]) -> dict[str, str]:
    """``hotkey=url`` pairs from ``--validator``."""
    validators: dict[str, str] = {}
    for item in items:
        hotkey, sep, url = item.partition("=")
        if not sep or not hotkey or not url:
            raise ConfigError(f"--validator expects <hotkey>=<url>, got {item!r}")
        validators[hotkey.strip()] = url.strip()
    return validators


def apply_cli(settings: Settings, validators: Sequence[str] = (), *, no_discover: bool = False) -> Settings:
    """The CLI overrides on top of the settings: ``--validator`` entries are added to ``MinerConfig.validators``
    (the CLI wins for a hotkey listed in both) and ``--no-discover`` turns ``discover_validators`` off."""
    miner = settings.miner
    update: dict[str, object] = {}
    extra = parse_validators(validators)
    if extra:
        update["validators"] = {**miner.validators, **extra}
    if no_discover:
        update["discover_validators"] = False
    if not update:
        return settings
    return settings.model_copy(update={"miner": miner.model_copy(update=update)})


def host_options(settings: Settings, signer: KeyBundle, *, reenroll: Sequence[str] = ()) -> HostOptions:
    """Host options from the settings (static probe links from ``MinerConfig.validators``); ``reenroll`` names
    configured ``adb:<serial>`` phones whose pinned identity is forgotten at start."""
    miner = settings.miner
    unknown = sorted(set(reenroll) - set(miner.phones))
    if unknown:
        raise ConfigError(f"--reenroll names {len(unknown)} phone(s) that are not in miner.phones")
    return HostOptions(
        signer=signer, network=settings.network, netuid=settings.netuid, timing=settings.timing,
        gateway_url=settings.gateway_url, host=HostInfo(country=miner.country, network=miner.network),
        state_dir=settings.state_dir("miner"), gateway_hotkey=settings.owner_hotkey,
        plaintext_bundles=miner.plaintext_bundles, status_listen=miner.status_listen,
        metrics_token=miner.metrics_token,
        public_listen=miner.public_listen, public_url=miner.public_url, static_validators=dict(miner.validators),
        discover_validators=miner.discover_validators, reenroll=frozenset(reenroll),
    )


async def run(settings: Settings, *, reenroll: Sequence[str] = ()) -> None:
    """Run one host until SIGTERM or SIGINT (``reenroll``: see :func:`host_options`)."""
    signer = load_signer(settings.miner.key, settings)
    options = host_options(settings, signer, reenroll=reenroll)
    transports = build_transports(settings, options.state_dir)
    chain = chain_from_settings(settings)
    await chain.connect()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)
    host = MinerHost(options, chain, transports)
    try:
        await host.run_until(stop)
    finally:
        await chain.close()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="spare-miner", description="Spare miner host")
    parser.add_argument("--validator", action="append", default=[], metavar="HOTKEY=URL",
                        help="extra validator probe link, added to SPARE_MINER__VALIDATORS (repeatable)")
    parser.add_argument("--no-discover", action="store_true",
                        help="do not dial validators from the metagraph (SPARE_MINER__DISCOVER_VALIDATORS=false)")
    parser.add_argument("--reenroll", action="append", default=[], metavar="adb:SERIAL",
                        help="accept the identity this phone reports now instead of the one pinned when it first "
                             "enrolled, e.g. after a factory reset (repeatable)")
    parser.add_argument("--text-logs", action="store_true", help="human-readable logs instead of JSON lines")
    args = parser.parse_args(argv)
    settings = load_settings()
    setup_logging("miner", settings.instance, json=not args.text_logs)
    try:
        asyncio.run(run(apply_cli(settings, args.validator, no_discover=args.no_discover), reenroll=args.reenroll))
    except (ConfigError, NetworkMismatch) as exc:
        log.error("configuration error: %s", exc, extra={"event": "config_error"})
        return 2
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
