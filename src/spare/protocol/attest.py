"""Attestation bundles and liveness nonces (see docs/ARCHITECTURE.md §5-6)."""

from __future__ import annotations

import hashlib
from typing import Literal

from pydantic import Field

from .common import B64, SS58, Hex64, WireModel
from .devices import HostInfo

TAG_BUNDLE = b"spare/bundle/v1"
TAG_SERIAL = b"spare/serial/v1"
TAG_ENROLL = b"spare/enroll/v1"
TAG_NONCE = b"spare/nonce/v1"
TAG_DEVICE_ID = b"spare/device/v1"
TAG_DEVICE_PUB = b"spare/devpub/v1"


class AttestationBundle(WireModel):
    """One phone's proof for one attestation period.

    ``identity_chain`` attests the persistent key ``K_id``. ``serial_chain`` attests a fresh key
    ``K_ser`` whose challenge binds the anchor block hash, the miner hotkey and ``SPKI(K_id)``.
    ``identity_sig`` is ``K_id``'s ECDSA-P256-SHA256 DER signature over :func:`bundle_preimage`.
    """

    v: Literal[1] = 1
    miner_hotkey: SS58
    device_pub: Hex64
    attest_period: int = Field(ge=0)
    anchor_block: int = Field(ge=0)
    anchor_block_hash: Hex64
    identity_chain: list[B64] = Field(min_length=1, max_length=8)
    serial_chain: list[B64] = Field(min_length=1, max_length=8)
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


def device_pub_from_spki(spki_der: bytes) -> str:
    """Public pseudonym of a phone: SHA256("spare/devpub/v1" || SPKI_DER(K_id))."""
    return hashlib.sha256(TAG_DEVICE_PUB + spki_der).hexdigest()


def device_id_from_attestation(manufacturer: str, model: str, serial: str) -> str:
    """Private dedupe id (validators only): SHA256("spare/device/v1"||0||manufacturer||0||model||0||serial)."""
    preimage = TAG_DEVICE_ID + b"\x00" + manufacturer.encode() + b"\x00" + model.encode() + b"\x00" + serial.encode()
    return hashlib.sha256(preimage).hexdigest()


def enroll_challenge(miner_hotkey: str) -> bytes:
    """Attestation challenge for K_id at enrollment."""
    return hashlib.sha256(TAG_ENROLL + miner_hotkey.encode()).digest()


def serial_challenge(anchor_block_hash_hex: str, miner_hotkey: str, identity_spki_der: bytes) -> bytes:
    """Attestation challenge for the per-period serial key K_ser."""
    return hashlib.sha256(
        TAG_SERIAL + bytes.fromhex(anchor_block_hash_hex) + miner_hotkey.encode() + identity_spki_der
    ).digest()


def bundle_preimage(anchor_block_hash_hex: str, miner_hotkey: str, serial_spki_der: bytes) -> bytes:
    """Bytes that K_id signs to bind itself to this period's K_ser."""
    return TAG_BUNDLE + bytes.fromhex(anchor_block_hash_hex) + miner_hotkey.encode() + serial_spki_der


def nonce_preimage(nonce_hex: str, validator_hotkey: str, device_pub: str) -> bytes:
    """Bytes that K_id signs to answer a validator's liveness nonce."""
    return TAG_NONCE + bytes.fromhex(nonce_hex) + validator_hotkey.encode() + device_pub.encode()
