"""RFC 6962 Merkle trees against the certificate-transparency reference vectors."""

from __future__ import annotations

import hashlib

import pytest
from hypothesis import given
from hypothesis import strategies as st

from spare.crypto.merkle import (
    EMPTY_ROOT,
    EMPTY_ROOT_HEX,
    MerkleError,
    inclusion_proof,
    leaf_hash,
    merkle_root,
    merkle_root_hex,
    node_hash,
    sorted_ascii_root,
    verify_inclusion,
)

# Leaves and roots from the certificate-transparency / trillian RFC 6962 test data.
CT_LEAVES = [
    b"",
    b"\x00",
    b"\x10",
    b"\x20\x21",
    b"\x30\x31",
    b"\x40\x41\x42\x43",
    bytes(range(0x50, 0x58)),
    bytes(range(0x60, 0x70)),
]
CT_ROOTS = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]
# (leaf index, tree size, audit path)
CT_PROOFS = [
    (0, 1, []),
    (0, 8, [
        "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
        "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
        "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
    ]),
    (5, 8, [
        "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
        "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    ]),
    (2, 3, ["fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125"]),
    (1, 5, [
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
        "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
    ]),
]


def test_empty_tree() -> None:
    assert merkle_root([]) == EMPTY_ROOT == hashlib.sha256(b"").digest()
    assert EMPTY_ROOT_HEX == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


@pytest.mark.parametrize("size", range(1, 9))
def test_ct_roots(size: int) -> None:
    assert merkle_root_hex(CT_LEAVES[:size]) == CT_ROOTS[size - 1]


def test_hash_prefixes() -> None:
    assert leaf_hash(b"x") == hashlib.sha256(b"\x00x").digest()
    assert node_hash(b"a" * 32, b"b" * 32) == hashlib.sha256(b"\x01" + b"a" * 32 + b"b" * 32).digest()


@pytest.mark.parametrize(("index", "size", "path"), CT_PROOFS)
def test_ct_inclusion_proofs(index: int, size: int, path: list[str]) -> None:
    leaves = CT_LEAVES[:size]
    proof = inclusion_proof(leaves, index)
    assert [p.hex() for p in proof] == path
    assert verify_inclusion(leaves[index], index, size, proof, bytes.fromhex(CT_ROOTS[size - 1]))


@pytest.mark.parametrize("size", range(1, 21))
def test_every_leaf_of_every_small_tree_proves(size: int) -> None:
    leaves = [b"leaf-%d" % i for i in range(size)]
    root = merkle_root(leaves)
    for index in range(size):
        proof = inclusion_proof(leaves, index)
        assert verify_inclusion(leaves[index], index, size, proof, root)
        assert not verify_inclusion(leaves[index] + b"!", index, size, proof, root)
        if size > 1:
            assert not verify_inclusion(leaves[index], (index + 1) % size, size, proof, root)
            assert not verify_inclusion(leaves[index], index, size, proof[:-1], root)
            assert not verify_inclusion(leaves[index], index, size, [*proof, root], root)


def test_malformed_verification_inputs_return_false() -> None:
    leaves = CT_LEAVES[:4]
    root = merkle_root(leaves)
    proof = inclusion_proof(leaves, 1)
    assert not verify_inclusion(leaves[1], -1, 4, proof, root)
    assert not verify_inclusion(leaves[1], 4, 4, proof, root)
    assert not verify_inclusion(leaves[1], 1, 0, proof, root)
    assert not verify_inclusion(leaves[1], 1, 4, proof, root[:31])
    assert not verify_inclusion(leaves[1], 1, 4, [proof[0][:31], proof[1]], root)


def test_proof_index_out_of_range() -> None:
    with pytest.raises(MerkleError):
        inclusion_proof([b"a"], 1)
    with pytest.raises(MerkleError):
        inclusion_proof([], 0)


def test_odd_trees_are_not_padded() -> None:
    three = [b"a", b"b", b"c"]
    assert merkle_root(three) != merkle_root([*three, b"c"])
    expected = node_hash(node_hash(leaf_hash(b"a"), leaf_hash(b"b")), leaf_hash(b"c"))
    assert merkle_root(three) == expected


def test_sorted_ascii_root() -> None:
    assert sorted_ascii_root(["b", "a"]) == merkle_root_hex([b"a", b"b"])
    assert sorted_ascii_root([]) == EMPTY_ROOT_HEX
    assert sorted_ascii_root(["B", "a"]) == merkle_root_hex([b"B", b"a"])  # byte order: upper case first
    with pytest.raises(MerkleError):
        sorted_ascii_root(["a", "a"])
    with pytest.raises(MerkleError):
        sorted_ascii_root(["Zürich"])


@given(st.lists(st.binary(max_size=40), min_size=1, max_size=40), st.data())
def test_property_inclusion_roundtrip(leaves: list[bytes], data: st.DataObject) -> None:
    index = data.draw(st.integers(min_value=0, max_value=len(leaves) - 1))
    root = merkle_root(leaves)
    proof = inclusion_proof(leaves, index)
    assert len(proof) <= max(1, (len(leaves) - 1).bit_length())
    assert verify_inclusion(leaves[index], index, len(leaves), proof, root)


@given(st.lists(st.binary(max_size=16), min_size=1, max_size=30), st.data())
def test_property_root_changes_with_any_leaf(leaves: list[bytes], data: st.DataObject) -> None:
    index = data.draw(st.integers(min_value=0, max_value=len(leaves) - 1))
    changed = leaves[:]
    changed[index] = leaves[index] + b"\xff"
    assert merkle_root(changed) != merkle_root(leaves)


@given(st.lists(st.text(alphabet=st.characters(min_codepoint=32, max_codepoint=126), max_size=12), unique=True))
def test_property_sorted_root_is_order_independent(items: list[str]) -> None:
    assert sorted_ascii_root(items) == sorted_ascii_root(reversed(items))
