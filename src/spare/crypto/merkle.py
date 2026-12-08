"""RFC 6962 (Certificate Transparency) Merkle trees over SHA-256.

* Leaf hash: ``SHA256(0x00 || data)``.
* Node hash: ``SHA256(0x01 || left || right)``.
* Empty tree: ``SHA256(b"")``.
* A tree of ``n > 1`` leaves splits at ``k``, the largest power of two strictly below ``n``. Odd trees are
  never padded or duplicated.

Inclusion proofs (audit paths) follow RFC 6962 §2.1.1; verification follows RFC 9162 §2.1.3.2.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Sequence

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
HASH_LEN = 32
EMPTY_ROOT = hashlib.sha256(b"").digest()
EMPTY_ROOT_HEX = EMPTY_ROOT.hex()


class MerkleError(ValueError):
    """Raised for invalid tree arguments (bad index, duplicate or non-ASCII set members, ...)."""


def leaf_hash(data: bytes) -> bytes:
    """RFC 6962 leaf hash of one data item."""
    return hashlib.sha256(LEAF_PREFIX + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    """RFC 6962 interior node hash."""
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def _split(n: int) -> int:
    """Largest power of two strictly smaller than ``n`` (``n >= 2``)."""
    return 1 << ((n - 1).bit_length() - 1)


def _subtree_root(hashes: Sequence[bytes]) -> bytes:
    if len(hashes) == 1:
        return hashes[0]
    k = _split(len(hashes))
    return node_hash(_subtree_root(hashes[:k]), _subtree_root(hashes[k:]))


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """Merkle Tree Hash of ``leaves`` (raw data items, not leaf hashes)."""
    if not leaves:
        return EMPTY_ROOT
    return _subtree_root([leaf_hash(d) for d in leaves])


def merkle_root_hex(leaves: Sequence[bytes]) -> str:
    """:func:`merkle_root` as 64 lower-case hex characters."""
    return merkle_root(leaves).hex()


def _path(index: int, hashes: Sequence[bytes]) -> list[bytes]:
    if len(hashes) == 1:
        return []
    k = _split(len(hashes))
    if index < k:
        return [*_path(index, hashes[:k]), _subtree_root(hashes[k:])]
    return [*_path(index - k, hashes[k:]), _subtree_root(hashes[:k])]


def inclusion_proof(leaves: Sequence[bytes], index: int) -> list[bytes]:
    """Audit path for ``leaves[index]``, ordered from the leaf's sibling up to the root's child."""
    if not 0 <= index < len(leaves):
        raise MerkleError(f"leaf index {index} outside a tree of {len(leaves)} leaves")
    return _path(index, [leaf_hash(d) for d in leaves])


def verify_inclusion(leaf: bytes, index: int, tree_size: int, proof: Sequence[bytes], root: bytes) -> bool:
    """True if ``leaf`` (raw data) sits at ``index`` of the tree of ``tree_size`` leaves with ``root``.

    Never raises: malformed arguments (negative index, wrong hash lengths, a proof of the wrong length)
    return False.
    """
    if not 0 <= index < tree_size or len(root) != HASH_LEN or any(len(p) != HASH_LEN for p in proof):
        return False
    fn, sn = index, tree_size - 1
    r = leaf_hash(leaf)
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def sorted_ascii_root(items: Iterable[str]) -> str:
    """Hex root over a set of ASCII strings, sorted by byte value (``available_root``, ``candidates_root``,
    device-set roots). Duplicates and non-ASCII members are rejected so every party hashes the same set."""
    members = list(items)
    try:
        encoded = sorted(m.encode("ascii") for m in members)
    except UnicodeEncodeError as exc:
        raise MerkleError("set members must be ASCII") from exc
    if any(a == b for a, b in zip(encoded, encoded[1:], strict=False)):
        raise MerkleError("set members must be unique")
    return merkle_root_hex(encoded)
