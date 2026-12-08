"""The gateway's keys and secrets, loaded once at startup through :mod:`spare.chain.keys`.

* owner hotkey: commits ledger roots (``sp1|...``) and is the btauth receiver of the hub and the relay;
* gateway signing key (sr25519): signs period headers, named in the owner's trust message;
* buyback coldkey: signs ``StakeBurn`` for card (and, on dev networks, fake) revenue;
* renter pepper: keys renter pseudonyms, payment references and the API-key hashes.

Dev URIs are accepted only on mock/local networks (enforced by ``Settings`` and :mod:`spare.chain.keys`).
For a dev URI the same keypair serves as coldkey and hotkey, so on dev networks the owner bundle also holds
the owner coldkey that signs the trust message.
"""

from __future__ import annotations

import logging
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..chain.keys import KeyBundle, dev_bundle, keypair_from_dev_uri, wallet_bundle
from ..config import KeySpec, Settings

log = logging.getLogger(__name__)

PEPPER_FILE = "renter_pepper"
PEPPER_BYTES = 32
MIN_PEPPER_BYTES = 16


class GatewayConfigError(RuntimeError):
    """The gateway cannot start with this configuration (missing key, mismatching public identity)."""


@dataclass(frozen=True)
class GatewayKeys:
    """Loaded key material. Never log or serialise this object."""

    owner: KeyBundle
    signer: Any  # sr25519 Keypair (bittensor.keyfiles.Keypair) for period headers
    buyback: KeyBundle | None

    @property
    def owner_hotkey(self) -> str:
        return self.owner.hotkey_ss58

    @property
    def gateway_key(self) -> str:
        return str(self.signer.ss58_address)

    @property
    def buyback_coldkey(self) -> str | None:
        return self.buyback.coldkey_ss58 if self.buyback is not None else None

    def __repr__(self) -> str:  # never show key material
        return f"GatewayKeys(owner={self.owner_hotkey}, gateway_key={self.gateway_key})"


def _bundle(spec: KeySpec, settings: Settings, *, need_coldkey: bool, hotkey: bool) -> KeyBundle:
    if spec.dev_uri is not None:
        return dev_bundle(spec.dev_uri, spec.dev_uri if hotkey else None, settings)
    assert spec.wallet is not None  # KeySpec guarantees exactly one source
    return wallet_bundle(spec.wallet, spec.hotkey or "default", spec.path, settings, need_coldkey=need_coldkey)


def _signing_keypair(spec: KeySpec, settings: Settings) -> Any:
    if spec.dev_uri is not None:
        return keypair_from_dev_uri(spec.dev_uri, settings)
    bundle = _bundle(spec, settings, need_coldkey=False, hotkey=True)
    if bundle.hotkey is None:
        raise GatewayConfigError("the gateway signing key wallet has no hotkey")
    return bundle.hotkey


def _expect(name: str, configured: str | None, loaded: str | None) -> None:
    if configured and loaded and configured != loaded:
        raise GatewayConfigError(f"settings.{name} differs from the loaded key")


def load_keys(settings: Settings) -> GatewayKeys:
    """Load the owner hotkey, the gateway signing key and the buyback coldkey from ``settings.gateway``.

    Raises:
        GatewayConfigError: a required key is missing or a key differs from the public identity in settings.
    """
    config = settings.gateway
    if config.owner is None:
        raise GatewayConfigError("settings.gateway.owner (the owner hotkey) is required")
    if config.signing_key is None:
        raise GatewayConfigError("settings.gateway.signing_key (the ledger signing key) is required")
    owner = _bundle(config.owner, settings, need_coldkey=False, hotkey=True)
    signer = _signing_keypair(config.signing_key, settings)
    buyback = (_bundle(config.buyback, settings, need_coldkey=True, hotkey=False)
               if config.buyback is not None else None)
    keys = GatewayKeys(owner=owner, signer=signer, buyback=buyback)
    _expect("owner_hotkey", settings.owner_hotkey, keys.owner_hotkey)
    _expect("gateway_key", settings.gateway_key, keys.gateway_key)
    _expect("buyback_coldkey", settings.buyback_coldkey, keys.buyback_coldkey)
    log.info("gateway keys loaded", extra={"event": "keys_loaded", "owner_hotkey": keys.owner_hotkey,
                                           "gateway_key": keys.gateway_key})
    return keys


def _parse_pepper(raw: bytes) -> bytes:
    text = raw.strip()
    try:
        decoded = bytes.fromhex(text.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        decoded = text
    if len(decoded) < MIN_PEPPER_BYTES:
        raise GatewayConfigError(f"the renter pepper must be at least {MIN_PEPPER_BYTES} bytes")
    return decoded


def load_pepper(settings: Settings, state_dir: Path) -> bytes:
    """The renter pepper from ``settings.gateway.renter_pepper_file``.

    On dev networks without a file, a random pepper is created once under ``state_dir`` (mode 0600) and
    reused after restarts, so pseudonyms and API keys stay stable.

    Raises:
        GatewayConfigError: no pepper file off dev networks, or a pepper shorter than 16 bytes.
    """
    path = settings.gateway.renter_pepper_file
    if path is not None:
        return _parse_pepper(Path(path).read_bytes())
    if not settings.is_dev_network:
        raise GatewayConfigError("settings.gateway.renter_pepper_file is required off dev networks")
    local = state_dir / PEPPER_FILE
    if not local.exists():
        fd = os.open(local, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(secrets.token_hex(PEPPER_BYTES))
        log.info("created a dev renter pepper", extra={"event": "pepper_created"})
    return _parse_pepper(local.read_bytes())
