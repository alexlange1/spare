"""Regression (localnet integration): block timestamps come from the raw block body, so a pruning node (state kept
for ~256 blocks) still answers ``block_timestamp_ms`` for old blocks, and the genesis block reads as 0.

The extrinsic bytes below are the real ``Timestamp.set`` inherent of block 5 on subtensor-localnet:v498."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from spare.chain.adapter import StateUnavailable
from spare.chain.bittensor_adapter import BittensorChain
from spare.chain.events import fetch_block_timestamp_ms, scale_compact, unsigned_call

TIMESTAMP_INHERENT = "0x280502000b1ceac753a201"  # len 10, bare v5, Timestamp(2).set(0), Compact<u64>
SIGNED = "0x49028400d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d01"
STAMP_MS = 1796701940252


def test_scale_compact_modes() -> None:
    assert scale_compact(bytes([0b0000_0100])) == (1, 1)
    assert scale_compact((69 << 2 | 1).to_bytes(2, "little")) == (69, 2)
    assert scale_compact((1_000_000 << 2 | 2).to_bytes(4, "little")) == (1_000_000, 4)
    big = STAMP_MS.to_bytes(6, "little")
    assert scale_compact(bytes([((len(big) - 4) << 2) | 3]) + big) == (STAMP_MS, 7)
    with pytest.raises(ValueError):
        scale_compact(b"\x01")


def test_unsigned_call_keeps_inherents_only() -> None:
    call = unsigned_call(bytes.fromhex(TIMESTAMP_INHERENT[2:]))
    assert call is not None and call[:2] == b"\x02\x00"
    assert scale_compact(call, 2)[0] == STAMP_MS
    assert unsigned_call(bytes.fromhex(SIGNED[2:])) is None  # 0x84: signed v4
    assert unsigned_call(b"") is None


class _Substrate:
    """The two private SDK calls the decoder uses: ``_read`` (RPC) and ``decode_scale`` (current runtime)."""

    def __init__(self, blocks: dict[str, list[str]], *, pruned: bool = True) -> None:
        self.blocks = blocks
        self.pruned = pruned

    async def _read(self, op: Any) -> Any:
        return await op(self)

    async def rpc_request(self, method: str, params: list[Any]) -> dict[str, Any]:
        assert method == "chain_getBlock"
        return {"jsonrpc": "2.0", "result": {"block": {"extrinsics": self.blocks[params[0]]}}}

    async def decode_scale(self, type_string: str, data: str) -> dict[str, Any]:
        assert type_string == "Call"
        raw = bytes.fromhex(data[2:])
        assert raw[:2] == b"\x02\x00"
        return {"call_module": "Timestamp", "call_function": "set",
                "call_args": [{"name": "now", "value": scale_compact(raw, 2)[0]}]}

    async def block_hash(self, block: int) -> str:
        return "0x" + f"{block:064x}"

    async def get_block(self, **_: Any) -> dict[str, Any]:
        raise AssertionError("decoding a whole block needs its runtime state, which a pruning node dropped")


async def test_fetch_block_timestamp_reads_the_inherent() -> None:
    client = SimpleNamespace(_substrate=_Substrate({"0xab": [TIMESTAMP_INHERENT, SIGNED], "0x00": []}))
    assert await fetch_block_timestamp_ms(client, "0xab") == STAMP_MS
    assert await fetch_block_timestamp_ms(client, "0x00") is None


async def test_adapter_timestamps_work_without_historic_state() -> None:
    blocks = {"0x" + f"{5:064x}": [TIMESTAMP_INHERENT], "0x" + f"{0:064x}": []}
    substrate = _Substrate(blocks)

    async def query(*_: Any, **__: Any) -> Any:
        raise StateUnavailable("state discarded")

    client = SimpleNamespace(endpoint="ws://127.0.0.1:9944", _substrate=substrate, query=query)
    chain = BittensorChain("local", "ws://127.0.0.1:9944", client=client)
    assert await chain.block_timestamp_ms(5) == STAMP_MS
    assert await chain.block_timestamp_ms(0) == 0  # genesis has no Timestamp.set inherent
