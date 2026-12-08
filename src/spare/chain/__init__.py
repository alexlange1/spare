"""Spare chain access: the :class:`~spare.chain.adapter.ChainAdapter` contract and its implementations.

Implementations (imported lazily, so importing this package never loads ``bittensor`` or ``fastapi``):

* :class:`spare.chain.fake.FakeChain` — in-memory fake chain (``memory://``), also the engine behind
  the ``spare-fakechain`` server.
* :class:`spare.chain.remote_fake.RemoteFakeChain` — HTTP client of the ``spare-fakechain`` server
  (``http://host:port``), so a multi-process demo shares one fake chain.
* :class:`spare.chain.bittensor_adapter.BittensorChain` — localnet, testnet and finney (bittensor 11.3.8),
  with :class:`spare.chain.bittensor_admin.BittensorAdmin` for localnet bootstrap.

This module also holds the rules every implementation applies identically (input validation, the two
extra error types and the list of ``sudo_set`` parameter names), so the fake predicts the real chain.
"""

from __future__ import annotations

import ipaddress
import math
from collections.abc import Mapping
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from .adapter import (
    BuybackEvent,
    ChainAdapter,
    ChainError,
    ChainUnavailable,
    CommitmentView,
    EmissionSnapshot,
    MetagraphView,
    NeuronView,
    StateUnavailable,
    TxResult,
)
from .admin import ChainAdmin

if TYPE_CHECKING:
    from ..config import Settings

__all__ = [
    "MAX_COMMITMENT_BYTES",
    "MAX_SERVICE_URL_BYTES",
    "SUDO_PARAMETERS",
    "AdminError",
    "BuybackEvent",
    "ChainAdapter",
    "ChainAdmin",
    "ChainError",
    "ChainUnavailable",
    "CommitmentView",
    "EmissionSnapshot",
    "MetagraphView",
    "NeuronView",
    "StateUnavailable",
    "SubnetNotFound",
    "TxResult",
    "admin_for",
    "axon_endpoint",
    "chain_from_settings",
    "check_commitment_data",
    "check_service_url",
    "check_weights",
    "normalize_block_hash",
]

MAX_COMMITMENT_BYTES = 128  # Commitments pallet ``Raw0..Raw128`` field
MAX_SERVICE_URL_BYTES = 256  # SubtensorModule ``set_service`` url limit

# Hyperparameters ``ChainAdmin.sudo_set`` understands on every implementation. Global parameters
# (``commitments_max_space``, ``admin_freeze_window``, ``tao_usd_uusd``) ignore ``netuid``.
SUDO_PARAMETERS = frozenset(
    {
        "weights_set_rate_limit",
        "commit_reveal_weights_enabled",
        "commit_reveal_period",
        "tempo",
        "commitments_max_space",
        "serving_rate_limit",
        "max_allowed_validators",
        "weights_version_key",
        "admin_freeze_window",
        "gamma_enabled",
        "tao_usd_uusd",
    }
)


class SubnetNotFound(ChainError):
    """The subnet does not exist at the requested block (a configuration error, not a transient one)."""


class AdminError(ChainError):
    """A :class:`ChainAdmin` operation failed on chain. ``name`` is the pallet error name when known."""

    def __init__(self, message: str, name: str | None = None) -> None:
        super().__init__(message)
        self.name = name


def check_commitment_data(data: str) -> bytes:
    """Validate a ``Commitments.set_commitment`` payload and return its bytes.

    Spare commits only non-empty printable ASCII of at most 128 bytes, which the pallet stores as one
    ``Raw<n>`` field (an empty payload would clear the commitment instead).
    """
    if not isinstance(data, str) or not data:
        raise ValueError("commitment data must be a non-empty string")
    if not data.isascii() or not data.isprintable():
        raise ValueError("commitment data must be printable ASCII")
    raw = data.encode("ascii")
    if len(raw) > MAX_COMMITMENT_BYTES:
        raise ValueError(f"commitment data is {len(raw)} bytes, at most {MAX_COMMITMENT_BYTES} are allowed")
    return raw


def check_weights(weights: Mapping[int, float]) -> None:
    """Validate a weight vector as the SDK does before quantising: uids in 0..65535, weights finite,
    non-negative and not all zero."""
    if not weights:
        raise ValueError("weights must not be empty")
    for uid, weight in weights.items():
        if isinstance(uid, bool) or not isinstance(uid, int) or not 0 <= uid <= 65535:
            raise ValueError(f"uid {uid!r} is not in 0..65535")
        if not math.isfinite(weight) or weight < 0:
            raise ValueError(f"weight {weight!r} for uid {uid} must be finite and non-negative")
    if max(weights.values()) <= 0:
        raise ValueError("all weights are zero")


def check_service_url(url: str) -> None:
    """Validate a ``set_service`` URL: http(s), with a host, at most 256 bytes."""
    if len(url.encode()) > MAX_SERVICE_URL_BYTES:
        raise ValueError(f"service url is longer than {MAX_SERVICE_URL_BYTES} bytes")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(f"service url {url!r} is not an http(s) url")


def axon_endpoint(ip: str, port: int) -> str:
    """Validate a ``serve_axon`` endpoint and render it as the metagraph does (``ip:port``, ``[v6]:port``)."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError as exc:
        raise ValueError(f"invalid ip address {ip!r}") from exc
    if int(address) == 0:
        raise ValueError("the unspecified address cannot be served")
    if not 1 <= port <= 65535:
        raise ValueError(f"invalid port {port}")
    return f"[{address}]:{port}" if address.version == 6 else f"{address}:{port}"


def normalize_block_hash(value: str) -> str:
    """64 lower-case hex characters without ``0x`` (the Spare convention for every hash)."""
    text = value.lower().removeprefix("0x")
    if len(text) != 64 or any(c not in "0123456789abcdef" for c in text):
        raise ValueError(f"not a 32-byte hex hash: {value!r}")
    return text


def chain_from_settings(settings: Settings) -> ChainAdapter:
    """The chain adapter the settings select (not yet connected).

    * ``mock`` with ``memory://`` (or no endpoint): the process-wide shared :class:`FakeChain`, auto-mining
      at ``fake_block_time_s`` with wall-clock block timestamps.
    * ``mock`` with ``http(s)://``: a :class:`RemoteFakeChain` client of the ``spare-fakechain`` server.
    * ``local``, ``test``, ``finney``: a :class:`BittensorChain`.
    """
    from ..config import Network

    endpoint = settings.chain_endpoint
    if settings.network is Network.MOCK:
        if endpoint is None or endpoint.startswith("memory://"):
            from .fake import shared_fake_chain

            return shared_fake_chain(endpoint or "memory://", block_time_s=settings.fake_block_time_s)
        if endpoint.startswith(("http://", "https://")):
            from .remote_fake import RemoteFakeChain

            return RemoteFakeChain(endpoint)
        raise ValueError(f"mock network needs a memory:// or http(s):// endpoint, not {endpoint!r}")
    from .bittensor_adapter import BittensorChain

    return BittensorChain.from_settings(settings)


def admin_for(chain: ChainAdapter, settings: Settings) -> ChainAdmin:
    """The :class:`ChainAdmin` for ``chain``: the fake chains administer themselves, localnet gets a
    :class:`BittensorAdmin` (which refuses public chains)."""
    if isinstance(chain, ChainAdmin):
        return chain
    from .bittensor_adapter import BittensorChain
    from .bittensor_admin import BittensorAdmin

    if not isinstance(chain, BittensorChain):
        raise TypeError(f"no admin for {type(chain).__name__}")
    return BittensorAdmin(chain, settings)
