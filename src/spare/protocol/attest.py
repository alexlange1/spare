"""Attestation bundles, liveness nonces and device-set commitments (docs/ARCHITECTURE.md §5-6).

Every preimage that a phone signs is built ON THE PHONE (agent app or simulated agent) from typed
arguments. The host never hands the phone raw bytes to sign: that would turn the phone into a signing
oracle for the miner. The functions below are the single source of truth for those preimages; the
Kotlin agent reproduces them byte for byte (golden vectors in tests/protocol).
"""

from __future__ import annotations

import hashlib
import re
from typing import Literal

from pydantic import Field

from .common import B64, SS58, CertB64, Hex64, WireModel
from .devices import HostInfo

TAG_BUNDLE = b"spare/bundle/v1"
TAG_SERIAL = b"spare/serial/v1"
TAG_ENROLL = b"spare/enroll/v1"
TAG_NONCE = b"spare/nonce/v1"
TAG_DEVICE_ID = b"spare/device/v1"
TAG_DEVICE_PUB = b"spare/devpub/v1"

# DevicePolicyManager ID attestation flags requested for K_ser (folded into its challenge).
ID_TYPE_BASE_INFO = 1
ID_TYPE_SERIAL = 2
SERIAL_ID_FLAGS = ID_TYPE_BASE_INFO | ID_TYPE_SERIAL

DEVICE_SET_PREFIX = "sd1"
_DEVICE_SET_RE = re.compile(r"^sd1\|(\d{1,12})\|(\d{1,6})\|([0-9a-f]{64})$")


class AttestationBundle(WireModel):
    """One phone's proof for one attestation period.

    ``identity_chain`` attests the persistent key ``K_id`` (verified ignoring certificate expiry, so
    every validator reaches the same verdict whenever it first sees the key). ``serial_chain`` attests a
    fresh key ``K_ser`` created by the phone with challenge
    :func:`serial_challenge` (anchor block hash, miner hotkey, SPKI(K_id), ID flags), verified as of the
    anchor block's timestamp. ``identity_sig`` is ``K_id``'s ECDSA-P256-SHA256 DER signature over
    :func:`bundle_preimage`. Validators require ``anchor_block == anchor_block(attest_period,
    attest_period_blocks)`` (:func:`anchor_block`), ``anchor_block_hash`` equal to their own finalized read, and
    ``attest_period`` in {current, current-1}.
    """

    v: Literal[1] = 1
    miner_hotkey: SS58
    device_pub: Hex64
    attest_period: int = Field(ge=0)
    anchor_block: int = Field(ge=0)
    anchor_block_hash: Hex64
    identity_chain: list[CertB64] = Field(min_length=2, max_length=8)
    serial_chain: list[CertB64] = Field(min_length=2, max_length=8)
    identity_sig: B64
    host: HostInfo
    created_ms: int = Field(ge=0)


class NonceRequest(WireModel):
    device_pub: Hex64
    nonce: Hex64
    validator_hotkey: SS58


class NonceResponse(WireModel):
    device_pub: Hex64
    nonce: Hex64
    signature: B64 = Field(description="K_id ECDSA-P256-SHA256 DER signature over nonce_preimage()")


def anchor_block(attest_period: int, attest_period_blocks: int) -> int:
    """The block whose hash anchors attestation period ``attest_period``: the period's first block,
    ``attest_period * attest_period_blocks``, except that period 0 anchors at block 1 because the genesis block
    carries no timestamp (``K_ser`` is verified as of the anchor block's timestamp)."""
    return max(1, attest_period * attest_period_blocks)


def device_pub_from_spki(spki_der: bytes) -> str:
    """Public pseudonym of a phone: SHA256("spare/devpub/v1" || SPKI_DER(K_id))."""
    return hashlib.sha256(TAG_DEVICE_PUB + spki_der).hexdigest()


def device_id_from_attestation(manufacturer: str, model: str, serial: str) -> str:
    """Private dedupe id (validators and gateway only). A hash for dedupe, not anonymity."""
    preimage = TAG_DEVICE_ID + b"\x00" + manufacturer.encode() + b"\x00" + model.encode() + b"\x00" + serial.encode()
    return hashlib.sha256(preimage).hexdigest()


def enroll_challenge(miner_hotkey: str) -> bytes:
    """Attestation challenge for K_id at enrollment (32 bytes)."""
    return hashlib.sha256(TAG_ENROLL + miner_hotkey.encode()).digest()


def serial_challenge(anchor_block_hash_hex: str, miner_hotkey: str, identity_spki_der: bytes,
                     id_flags: int = SERIAL_ID_FLAGS) -> bytes:
    """Attestation challenge for the per-period serial key K_ser (32 bytes). Computed by the phone."""
    return hashlib.sha256(
        TAG_SERIAL
        + bytes([id_flags])
        + bytes.fromhex(anchor_block_hash_hex)
        + miner_hotkey.encode()
        + identity_spki_der
    ).digest()


def bundle_preimage(anchor_block_hash_hex: str, miner_hotkey: str, serial_spki_der: bytes) -> bytes:
    """Bytes that K_id signs to bind itself to this period's K_ser. Computed by the phone."""
    return TAG_BUNDLE + bytes.fromhex(anchor_block_hash_hex) + miner_hotkey.encode() + serial_spki_der


def nonce_preimage(nonce_hex: str, validator_hotkey: str, device_pub: str) -> bytes:
    """Bytes that K_id signs to answer a validator's liveness nonce. Computed by the phone."""
    return TAG_NONCE + bytes.fromhex(nonce_hex) + validator_hotkey.encode() + device_pub.encode()


def device_set_payload(attest_period: int, count: int, root_hex: str) -> str:
    """ASCII commitment a miner hotkey writes once per attestation period: the RFC 6962 root over its
    sorted device_pub hex strings. Validators use the unbroken run of these commitments to pick the keeper
    when one device_id shows up under several hotkeys."""
    return f"{DEVICE_SET_PREFIX}|{attest_period}|{count}|{root_hex}"


def parse_device_set_payload(data: str) -> tuple[int, int, str] | None:
    m = _DEVICE_SET_RE.match(data.strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), m.group(3)
