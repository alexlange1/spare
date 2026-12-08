"""Software stand-in for AndroidKeyStore: the simulated phone's persistent identity key ``K_id``.

On a real phone ``K_id`` lives in the TEE and survives reboots and app restarts. The SimAgent keeps it in a
directory instead (the miner host's state dir, docs/ARCHITECTURE.md §14), so ``device_pub`` survives process
restarts. Without a directory the key lives in memory only.

Files (dev networks only, written atomically, the key with mode 0600):

* ``kid.pem`` — the P-256 private key (PKCS#8 PEM, unencrypted);
* ``identity.json`` — the enrolled miner hotkey, the attestation chain and the facts of the phone it belongs to
  (manufacturer, brand, model and a SHA-256 of the serial, never the serial itself).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ...crypto import p256
from ...protocol.attest import device_pub_from_spki
from ...protocol.common import b64d, b64e

log = logging.getLogger(__name__)

KEY_FILE = "kid.pem"
IDENTITY_FILE = "identity.json"
_FORMAT_VERSION = 1


class KeyStoreError(RuntimeError):
    """The stored identity is unreadable or belongs to another phone."""


@dataclass(frozen=True)
class DeviceFingerprint:
    """What ties a stored key to one simulated phone."""

    manufacturer: str
    brand: str
    model: str
    serial_sha256: str

    @classmethod
    def of(cls, manufacturer: str, brand: str, model: str, serial: str) -> DeviceFingerprint:
        return cls(manufacturer, brand, model, hashlib.sha256(serial.encode()).hexdigest())

    def as_dict(self) -> dict[str, str]:
        return {"manufacturer": self.manufacturer, "brand": self.brand, "model": self.model,
                "serial_sha256": self.serial_sha256}


@dataclass(frozen=True)
class StoredIdentity:
    """An enrolled ``K_id``: the private key, the hotkey it was enrolled for and its chain (DER, leaf first)."""

    private_key: ec.EllipticCurvePrivateKey
    miner_hotkey: str
    chain: tuple[bytes, ...]

    @property
    def spki_der(self) -> bytes:
        return p256.spki_der_of(self.private_key.public_key())

    @property
    def device_pub(self) -> str:
        return device_pub_from_spki(self.spki_der)


class SimKeyStore:
    """Load, save and delete one phone's :class:`StoredIdentity` (in ``directory``, or in memory)."""

    def __init__(self, directory: Path | None, fingerprint: DeviceFingerprint) -> None:
        self._dir = directory
        self._fingerprint = fingerprint

    @property
    def persistent(self) -> bool:
        return self._dir is not None

    def load(self) -> StoredIdentity | None:
        """The stored identity, or None when nothing is stored. Raises :class:`KeyStoreError` for unreadable
        files or files that belong to a different phone."""
        if self._dir is None:
            return None
        key_path, info_path = self._dir / KEY_FILE, self._dir / IDENTITY_FILE
        if not key_path.exists() and not info_path.exists():
            return None
        try:
            key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
            info = json.loads(info_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError) as exc:
            raise KeyStoreError(f"cannot read the simulated identity in {self._dir}: {exc}") from exc
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
            raise KeyStoreError("the stored identity key is not EC P-256")
        identity = _parse_info(info, key)
        if info.get("device") != self._fingerprint.as_dict():
            raise KeyStoreError(f"the identity in {self._dir} belongs to another simulated phone")
        return identity

    def save(self, identity: StoredIdentity) -> None:
        """Persist ``identity`` (no-op without a directory)."""
        if self._dir is None:
            return
        self._dir.mkdir(parents=True, exist_ok=True)
        pem = identity.private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption())
        info = {"v": _FORMAT_VERSION, "miner_hotkey": identity.miner_hotkey,
                "chain_b64": [b64e(cert) for cert in identity.chain], "device": self._fingerprint.as_dict()}
        _write_atomic(self._dir / KEY_FILE, pem, private=True)
        _write_atomic(self._dir / IDENTITY_FILE, json.dumps(info, indent=2, sort_keys=True).encode(), private=False)
        log.info("stored simulated K_id device_pub=%s", identity.device_pub)

    def delete(self) -> None:
        """Remove the stored identity (no-op when nothing is stored)."""
        if self._dir is None:
            return
        for name in (KEY_FILE, IDENTITY_FILE):
            (self._dir / name).unlink(missing_ok=True)


def _parse_info(info: object, key: ec.EllipticCurvePrivateKey) -> StoredIdentity:
    if not isinstance(info, dict) or info.get("v") != _FORMAT_VERSION:
        raise KeyStoreError("unsupported simulated identity file")
    hotkey, chain = info.get("miner_hotkey"), info.get("chain_b64")
    if not isinstance(hotkey, str) or not isinstance(chain, list) or not chain:
        raise KeyStoreError("simulated identity file lacks the hotkey or the chain")
    try:
        certs = tuple(b64d(item) for item in chain)
    except (TypeError, ValueError) as exc:
        raise KeyStoreError("simulated identity chain is not base64") from exc
    return StoredIdentity(private_key=key, miner_hotkey=hotkey, chain=certs)


def _write_atomic(path: Path, data: bytes, *, private: bool) -> None:
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if private else 0o644)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
