"""Spare attestation: the anti-emulator / anti-clone gate (docs/ARCHITECTURE.md §6).

* :mod:`.der`, :mod:`.cbor` — tolerant, capped DER reader and minimal CBOR codec.
* :mod:`.record` — typed KeyDescription / AuthorizationList / RootOfTrust and provisioning info.
* :mod:`.chain` — chain verification (leaf first, SPKI root pin, RKP vs factory, expiry "as of").
* :mod:`.roots` — Google root pins and :class:`TrustAnchors` (sim root only via ``allow_sim_root``).
* :mod:`.status` — Google's status list (revocation).
* :mod:`.policy` — admission rules with enforce / shadow / off modes.
* :mod:`.bundle` — identity-chain, bundle and nonce verification.
* :mod:`.simca` — the Spare simulation CA for simulated phones and tests.
"""

from .bundle import (
    AnchorBlock,
    AttestedFacts,
    BundleVerdict,
    IdentityVerdict,
    VerifierConfig,
    verify_bundle,
    verify_identity_chain,
    verify_nonce_signature,
)
from .chain import ChainKind, ChainReport, ExpiryPolicy, verify_chain
from .policy import Mode, PolicyConfig, PolicyConfigError, Rule, Violation
from .roots import GOOGLE_ROOT_PINS, TrustAnchorError, TrustAnchors
from .simca import SIM_AGENT_SIGNING_DIGEST, ChainOptions, SimCA, SimDevice
from .status import StatusList, StatusListClient, StatusListError

__all__ = [
    "GOOGLE_ROOT_PINS",
    "SIM_AGENT_SIGNING_DIGEST",
    "AnchorBlock",
    "AttestedFacts",
    "BundleVerdict",
    "ChainKind",
    "ChainOptions",
    "ChainReport",
    "ExpiryPolicy",
    "IdentityVerdict",
    "Mode",
    "PolicyConfig",
    "PolicyConfigError",
    "Rule",
    "SimCA",
    "SimDevice",
    "StatusList",
    "StatusListClient",
    "StatusListError",
    "TrustAnchorError",
    "TrustAnchors",
    "VerifierConfig",
    "Violation",
    "verify_bundle",
    "verify_chain",
    "verify_identity_chain",
    "verify_nonce_signature",
]
