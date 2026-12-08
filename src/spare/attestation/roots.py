"""Trust anchors: the attestation roots Spare accepts, pinned by SHA-256 of the root's SubjectPublicKeyInfo.

Pin by SPKI, never by certificate bytes: Google re-issued the RSA root four times with the same key and
subject, and devices ship whichever certificate version they have.

The Spare simulation root may only be added through :meth:`TrustAnchors.from_settings`, which requires
:func:`spare.config.allow_sim_root` (dev network and a genesis hash that is not Finney's or testnet's).
:class:`TrustAnchors` cannot be constructed directly: its constructor demands a module-private token, so
every instance went through one of the two factory methods below.
"""

from __future__ import annotations

import hashlib
import logging
import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Literal

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from ..config import Settings, allow_sim_root

logger = logging.getLogger(__name__)

GOOGLE_RSA_ROOT_SPKI_SHA256 = "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae"
GOOGLE_EC_ROOT_SPKI_SHA256 = "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec"

# Checked 8 Dec 2026 against https://android.googleapis.com/attestation/root (research brief 02, §3).
GOOGLE_ROOT_PINS: Mapping[str, str] = MappingProxyType({
    GOOGLE_RSA_ROOT_SPKI_SHA256: "google-rsa-f92009e853b6b045",  # RSA-4096, re-issued 2016/2019/2021/2022
    GOOGLE_EC_ROOT_SPKI_SHA256: "google-ec-key-attestation-ca1",  # EC P-384, signs RKP chains since Feb 2026
})
SIM_ROOT_LABEL = "spare-sim"

AnchorMode = Literal["google", "sim", "google+sim"]
_SPKI_HEX = re.compile(r"^[0-9a-f]{64}$")
_CONSTRUCTION_TOKEN = object()


class TrustAnchorError(RuntimeError):
    """Raised when a trust-anchor configuration is refused (e.g. the sim root outside a dev chain)."""


def spki_der(cert: x509.Certificate) -> bytes:
    """DER SubjectPublicKeyInfo of a certificate's key."""
    return cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def spki_sha256(cert: x509.Certificate) -> str:
    """Lower-case hex SHA-256 of the certificate's SubjectPublicKeyInfo."""
    return hashlib.sha256(spki_der(cert)).hexdigest()


class TrustAnchors:
    """An immutable set of pinned roots. Build it with :meth:`google` or :meth:`from_settings`."""

    __slots__ = ("_mode", "_pins")

    def __init__(self, pins: Mapping[str, str], mode: AnchorMode, token: object) -> None:
        if token is not _CONSTRUCTION_TOKEN:
            raise TrustAnchorError("use TrustAnchors.google() or TrustAnchors.from_settings()")
        self._pins: Mapping[str, str] = MappingProxyType(dict(pins))
        self._mode: AnchorMode = mode

    def __setattr__(self, name: str, value: object) -> None:
        if hasattr(self, name):
            raise AttributeError("TrustAnchors is immutable")
        object.__setattr__(self, name, value)

    def __reduce__(self) -> tuple[object, ...]:
        raise TypeError("TrustAnchors cannot be copied or pickled; build it with a factory method")

    def __repr__(self) -> str:
        return f"TrustAnchors(mode={self._mode!r}, labels={sorted(self._pins.values())!r})"

    @property
    def pins(self) -> Mapping[str, str]:
        """SPKI SHA-256 hex -> label (read-only)."""
        return self._pins

    @property
    def mode(self) -> AnchorMode:
        return self._mode

    @classmethod
    def google(cls) -> TrustAnchors:
        """Google's two attestation roots only (production)."""
        return cls(GOOGLE_ROOT_PINS, "google", _CONSTRUCTION_TOKEN)

    @classmethod
    def from_settings(cls, settings: Settings, genesis_hash_hex: str, *,
                      sim_root_spki_sha256: str | None = None) -> TrustAnchors:
        """Anchors for ``settings.trust_anchors``.

        ``genesis_hash_hex`` must be read from the connected chain (block 0). Modes that include the sim root
        are refused unless :func:`spare.config.allow_sim_root` holds for it, and need the sim root's SPKI
        SHA-256 (``SimCA.root_spki_sha256``): ``sim_root_spki_sha256`` when given (a CLI override), else
        ``settings.sim_root_spki_sha256``.
        """
        mode: AnchorMode = settings.trust_anchors
        if mode == "google":
            return cls.google()
        if not allow_sim_root(settings, genesis_hash_hex):
            raise TrustAnchorError(
                f"the simulation trust root is refused on network {settings.network.value} with this genesis")
        pin = sim_root_spki_sha256 or settings.sim_root_spki_sha256
        if pin is None or not _SPKI_HEX.match(pin):
            raise TrustAnchorError("trust anchors with the sim root need the sim root SPKI SHA-256 (64 hex)")
        if pin in GOOGLE_ROOT_PINS:
            raise TrustAnchorError("the sim root SPKI must differ from Google's roots")
        pins = dict(GOOGLE_ROOT_PINS) if mode == "google+sim" else {}
        pins[pin] = SIM_ROOT_LABEL
        logger.warning("attestation trust anchors include the Spare simulation root (mode=%s)", mode)
        return cls(pins, mode, _CONSTRUCTION_TOKEN)

    def label_for(self, root: x509.Certificate) -> str | None:
        """The pin label of ``root``, or None if it is not pinned."""
        return self.pins.get(spki_sha256(root))

    @property
    def includes_sim_root(self) -> bool:
        return SIM_ROOT_LABEL in self.pins.values()
