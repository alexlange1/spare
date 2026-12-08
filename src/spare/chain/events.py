"""Decoding of raw subtensor blocks, events and commitment records (bittensor 11.3.8).

The SDK has no public events accessor: ``client._substrate.events(block_hash)`` is the only one. Every use
of that private attribute (also for block hashes and raw blocks), and every assumption about the decoded
shapes, lives in this module so a future SDK change breaks exactly one place. The shapes were pinned on
``subtensor-localnet:v498``:

* an event record is ``{"phase", "extrinsic_idx", "module_id", "event_id", "attributes", ...}`` (also
  nested under ``"event"``); attributes are a dict for named fields and a tuple for unnamed ones;
* ``AddStakeBurn{netuid, hotkey, amount, alpha}`` with ``AlphaBurned(coldkey, hotkey, alpha, netuid)`` and
  ``StakeAdded(coldkey, hotkey, tao, alpha, netuid, ...)`` in the same extrinsic;
* ``GammaMinted{netuid, coldkey, hotkey, daily_spend_cap, tao, alpha, value, gamma}``;
* a block's extrinsics decode to dicts with ``address`` (the signer, absent on inherents) and ``call``
  (``call_module``, ``call_function``, ``call_args``); ``Timestamp.set`` carries ``now`` in ms;
* ``Commitments.CommitmentOf`` decodes to ``{"deposit", "block", "info": {"fields": [{"Raw70": "0x…"}]}}``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from .adapter import BuybackEvent


@dataclass(frozen=True)
class EventRecord:
    """One decoded ``System.Events`` entry."""

    module: str
    name: str
    attributes: Any
    extrinsic_index: int | None  # None for events outside an extrinsic (initialization, finalization)


def parse_event_records(raw: Iterable[Any]) -> list[EventRecord]:
    """Normalise the transport's decoded event records (dicts or objects carrying ``.value``)."""
    records = []
    for entry in raw:
        record = getattr(entry, "value", entry)
        if not isinstance(record, Mapping):
            continue
        event = record.get("event", record)
        if not isinstance(event, Mapping):
            continue
        module, name = event.get("module_id"), event.get("event_id")
        if not isinstance(module, str) or not isinstance(name, str):
            continue
        index = record.get("extrinsic_idx")
        records.append(
            EventRecord(
                module=module,
                name=name,
                attributes=event.get("attributes"),
                extrinsic_index=int(index) if index is not None else None,
            )
        )
    return records


def extrinsic_signers(extrinsics: Sequence[Any]) -> dict[int, str]:
    """Signer SS58 of every signed extrinsic in a block, by extrinsic index."""
    signers: dict[int, str] = {}
    for index, extrinsic in enumerate(extrinsics):
        value = getattr(extrinsic, "value", extrinsic)
        if isinstance(value, Mapping) and isinstance(value.get("address"), str):
            signers[index] = value["address"]
    return signers


def timestamp_ms_from_extrinsics(extrinsics: Sequence[Any]) -> int | None:
    """The block timestamp (ms) from its ``Timestamp.set`` inherent, or None if it did not decode."""
    for extrinsic in extrinsics:
        value = getattr(extrinsic, "value", extrinsic)
        call = value.get("call") if isinstance(value, Mapping) else None
        if not isinstance(call, Mapping) or call.get("call_module") != "Timestamp":
            continue
        for arg in call.get("call_args") or []:
            if isinstance(arg, Mapping) and arg.get("name", "now") == "now" and arg.get("value") is not None:
                return int(arg["value"])
    return None


def _field(attributes: Any, name: str, position: int) -> Any:
    if isinstance(attributes, Mapping):
        return attributes.get(name)
    if isinstance(attributes, Sequence) and not isinstance(attributes, str) and len(attributes) > position:
        return attributes[position]
    return None


def buyback_events_in_block(
    records: Sequence[EventRecord], *, netuid: int, block: int, signers: Mapping[int, str]
) -> list[BuybackEvent]:
    """The ``AddStakeBurn`` and ``GammaMinted`` events of one block on ``netuid``.

    ``signer_coldkey`` is the coldkey whose TAO was spent: ``GammaMinted`` names it, and for
    ``AddStakeBurn`` it is the coldkey of the ``AlphaBurned`` event of the same extrinsic. If that event is
    missing, the extrinsic signer is used instead (``signers``). Events without an extrinsic are skipped.
    """
    burned_by: dict[tuple[int, str], str] = {}
    for record in records:
        if record.module == "SubtensorModule" and record.name == "AlphaBurned" and record.extrinsic_index is not None:
            coldkey, hotkey = _field(record.attributes, "coldkey", 0), _field(record.attributes, "hotkey", 1)
            if isinstance(coldkey, str) and isinstance(hotkey, str):
                burned_by.setdefault((record.extrinsic_index, hotkey), coldkey)

    events = []
    for record in records:
        if record.module != "SubtensorModule" or record.extrinsic_index is None:
            continue
        attrs = record.attributes
        if not isinstance(attrs, Mapping) or _int_or_none(attrs.get("netuid")) != netuid:
            continue
        hotkey = str(attrs.get("hotkey"))
        kind: Literal["stake_burn", "gamma_mint"]
        if record.name == "AddStakeBurn":
            kind, amount = "stake_burn", int(attrs["amount"])
            coldkey = burned_by.get((record.extrinsic_index, hotkey)) or signers.get(record.extrinsic_index)
        elif record.name == "GammaMinted":
            kind, amount = "gamma_mint", int(attrs["tao"])
            coldkey = attrs.get("coldkey") or signers.get(record.extrinsic_index)
        else:
            continue
        if not coldkey:
            continue
        events.append(
            BuybackEvent(
                kind=kind,
                block=block,
                extrinsic_index=record.extrinsic_index,
                signer_coldkey=str(coldkey),
                hotkey=hotkey,
                amount_rao=amount,
            )
        )
    return events


def needs_signers(records: Sequence[EventRecord], netuid: int) -> bool:
    """Whether :func:`buyback_events_in_block` must fall back to extrinsic signers for this block."""
    burned = {
        (r.extrinsic_index, _field(r.attributes, "hotkey", 1))
        for r in records
        if r.module == "SubtensorModule" and r.name == "AlphaBurned"
    }
    for record in records:
        attrs = record.attributes
        if record.module != "SubtensorModule" or not isinstance(attrs, Mapping):
            continue
        if _int_or_none(attrs.get("netuid")) != netuid:
            continue
        if record.name == "AddStakeBurn" and (record.extrinsic_index, attrs.get("hotkey")) not in burned:
            return True
        if record.name == "GammaMinted" and not attrs.get("coldkey"):
            return True
    return False


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def commitment_fields_text(fields: Sequence[Any]) -> str | None:
    """The text of a commitment's ``Raw<n>`` fields (concatenated), or None if it holds no raw data.

    Bytes that are not UTF-8 render as ``0x`` hex, as the SDK does, so they can never equal an ASCII
    payload Spare wrote.
    """
    raw = b""
    found = False
    for entry in fields:
        if not isinstance(entry, Mapping):
            continue
        for variant, value in entry.items():
            if str(variant).startswith("Raw") and value is not None:
                raw += _bytes(value)
                found = True
    if not found:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return "0x" + raw.hex()


def _bytes(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        return bytes.fromhex(value[2:]) if value.startswith("0x") else value.encode("utf-8")
    if isinstance(value, Sequence):
        return bytes(int(b) for b in value)
    raise TypeError(f"unexpected commitment field value {type(value).__name__}")


def decode_commitment_record(record: Any) -> tuple[int, str] | None:
    """``(inclusion block, text)`` of a ``Commitments.CommitmentOf`` record, or None if empty or not raw."""
    if not isinstance(record, Mapping):
        return None
    info = record.get("info")
    fields = info.get("fields") if isinstance(info, Mapping) else None
    text = commitment_fields_text(fields or [])
    if text is None:
        return None
    return int(record["block"]), text


async def fetch_block_hash(client: Any, block: int) -> str | None:
    """The ``0x`` hash of block ``block`` as the node reports it (the SDK keeps this lookup private)."""
    value = await client._substrate.block_hash(block)
    return str(value) if value else None


async def fetch_block_events(client: Any, block_hash: str) -> list[EventRecord]:
    """Decoded events of one block (``block_hash`` with ``0x``). Uses the SDK's private substrate handle."""
    return parse_event_records(await client._substrate.events(block_hash))


def scale_compact(data: bytes, offset: int = 0) -> tuple[int, int]:
    """A SCALE compact integer at ``offset``: ``(value, offset after it)``. Raises ValueError when truncated."""
    if offset >= len(data):
        raise ValueError("truncated compact integer")
    first = data[offset]
    mode = first & 0b11
    if mode == 0:
        return first >> 2, offset + 1
    width = {1: 2, 2: 4}.get(mode)
    if width is not None:
        if offset + width > len(data):
            raise ValueError("truncated compact integer")
        return int.from_bytes(data[offset:offset + width], "little") >> 2, offset + width
    length = (first >> 2) + 4
    if offset + 1 + length > len(data):
        raise ValueError("truncated compact integer")
    return int.from_bytes(data[offset + 1:offset + 1 + length], "little"), offset + 1 + length


def unsigned_call(extrinsic: bytes) -> bytes | None:
    """The encoded call of an unsigned extrinsic (v4 unsigned ``0x04`` or v5 bare ``0x05``, i.e. an inherent),
    or None for signed, general or malformed ones."""
    try:
        length, start = scale_compact(extrinsic)
    except ValueError:
        return None
    body = extrinsic[start:start + length]
    if len(body) < 3 or body[0] not in (0x04, 0x05):
        return None
    return body[1:]


async def fetch_block_timestamp_ms(client: Any, block_hash: str) -> int | None:
    """The ``Timestamp.set`` value of a block read from its raw body (``chain_getBlock``), with only the inherents
    decoded against the connected runtime. Unlike :func:`fetch_block_extrinsics` this needs no state at that block,
    so it works for blocks a pruning node no longer keeps state for. None if the block has no timestamp inherent
    (the genesis block)."""
    substrate = client._substrate
    response = await substrate._read(lambda raw: raw.rpc_request("chain_getBlock", [block_hash]))
    body = response.get("result", response) if isinstance(response, Mapping) else None
    block = body.get("block") if isinstance(body, Mapping) else None
    for item in (block or {}).get("extrinsics") or []:
        call = unsigned_call(bytes.fromhex(str(item).removeprefix("0x")))
        if call is None:
            continue
        stamp = timestamp_ms_from_extrinsics([{"call": await substrate.decode_scale("Call", "0x" + call.hex())}])
        if stamp is not None:
            return stamp
    return None


async def fetch_block_extrinsics(client: Any, block: int) -> list[Any]:
    """Decoded extrinsics of one block (undecodable entries are None). Block bodies survive state pruning."""
    raw = await client._substrate.get_block(block_number=block)
    return list((raw or {}).get("extrinsics") or [])
