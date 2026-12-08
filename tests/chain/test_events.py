"""Decoding of raw subtensor events, extrinsics and commitment records (shapes pinned on localnet v498)."""

from __future__ import annotations

from types import SimpleNamespace

from hypothesis import given
from hypothesis import strategies as st

from spare.chain import BuybackEvent
from spare.chain.events import (
    buyback_events_in_block,
    commitment_fields_text,
    decode_commitment_record,
    extrinsic_signers,
    needs_signers,
    parse_event_records,
    timestamp_ms_from_extrinsics,
)

COLD = "5DAEP3R54GiHBimafBJ2QkUpCQAMrw94FGEv5XTvmoNHwFns"
HOT = "5CZvBdXQwVbJtXr2hTcy6ZYUEmgRrpyYrnKHBC4ZYYKZv5Q5"
RENTER_COLD = "5FNaHFGneoKUB8x15WZMKxEniKsRvi4hXrWPbpJ9CYtMNWm2"
RENTER_HOT = "5FFAYWUkUooSoC8PWpfTaRLUBotD9REDWNJSsXNFHNVqPMqL"


def _record(module: str, name: str, attributes: object, index: int | None) -> dict:
    event = {"event_index": "0000", "module_id": module, "event_id": name, "attributes": attributes}
    phase = "ApplyExtrinsic" if index is not None else "Initialization"
    return {"phase": phase, "extrinsic_idx": index, "event": event, **event, "topics": []}


# A shielded stake burn as localnet v498 emits it (MevShield carrier at 2, the inner call at 3).
SHIELDED_STAKE_BURN = [
    _record("Balances", "Issued", {"amount": 1_000_000_000}, None),
    _record("MevShield", "EncryptedSubmitted", {"id": "0xde1d", "who": COLD}, 2),
    _record("SubtensorModule", "StakeAdded", (COLD, HOT, 10_000_000_000, 9_702_109_338, 2, 5_035_477), 3),
    _record("SubtensorModule", "AlphaBurned", (COLD, HOT, 9_702_109_338, 2), 3),
    _record("SubtensorModule", "AddStakeBurn", {"netuid": 2, "hotkey": HOT, "amount": 10_000_000_000}, 3),
    _record("System", "ExtrinsicSuccess", {"dispatch_info": {}}, 3),
]

GAMMA_MINT = [
    _record(
        "SubtensorModule",
        "GammaMinted",
        {
            "netuid": 2,
            "coldkey": RENTER_COLD,
            "hotkey": RENTER_HOT,
            "daily_spend_cap": None,
            "tao": 1_000_000_000,
            "alpha": 588_367_314,
            "value": 619_178_888,
            "gamma": 247_671_555_200,
        },
        2,
    )
]

EXTRINSICS = [
    {
        "call": {
            "call_module": "Timestamp",
            "call_function": "set",
            "call_args": [{"name": "now", "value": 1_796_694_178_256}],
        }
    },
    {"call": {"call_module": "MevShield", "call_function": "announce_next_key", "call_args": []}},
    {"address": COLD, "call": {"call_module": "SubtensorModule", "call_function": "add_stake_burn"}},
    None,
]


def test_parse_event_records_normalises_shapes() -> None:
    records = parse_event_records(
        [*SHIELDED_STAKE_BURN, "garbage", {"event": "x"}, SimpleNamespace(value=GAMMA_MINT[0])]
    )
    assert [(r.module, r.name, r.extrinsic_index) for r in records] == [
        ("Balances", "Issued", None),
        ("MevShield", "EncryptedSubmitted", 2),
        ("SubtensorModule", "StakeAdded", 3),
        ("SubtensorModule", "AlphaBurned", 3),
        ("SubtensorModule", "AddStakeBurn", 3),
        ("System", "ExtrinsicSuccess", 3),
        ("SubtensorModule", "GammaMinted", 2),
    ]


def test_stake_burn_takes_the_coldkey_from_alpha_burned() -> None:
    records = parse_event_records(SHIELDED_STAKE_BURN)
    assert not needs_signers(records, 2)
    assert buyback_events_in_block(records, netuid=2, block=132, signers={}) == [
        BuybackEvent("stake_burn", 132, 3, COLD, HOT, 10_000_000_000)
    ]
    assert buyback_events_in_block(records, netuid=3, block=132, signers={}) == []


def test_stake_burn_without_alpha_burned_falls_back_to_the_signer() -> None:
    records = parse_event_records([r for r in SHIELDED_STAKE_BURN if r["event_id"] != "AlphaBurned"])
    assert needs_signers(records, 2)
    events = buyback_events_in_block(records, netuid=2, block=9, signers={3: "5Signer"})
    assert events == [BuybackEvent("stake_burn", 9, 3, "5Signer", HOT, 10_000_000_000)]
    assert buyback_events_in_block(records, netuid=2, block=9, signers={}) == []


def test_gamma_mint_is_a_buyback_of_the_tao_spent() -> None:
    records = parse_event_records(GAMMA_MINT)
    assert buyback_events_in_block(records, netuid=2, block=325, signers={}) == [
        BuybackEvent("gamma_mint", 325, 2, RENTER_COLD, RENTER_HOT, 1_000_000_000)
    ]


def test_extrinsic_signers_and_timestamp() -> None:
    assert extrinsic_signers(EXTRINSICS) == {2: COLD}
    assert timestamp_ms_from_extrinsics(EXTRINSICS) == 1_796_694_178_256
    assert timestamp_ms_from_extrinsics([None, {"call": "bad"}]) is None


def test_commitment_record_decoding() -> None:
    payload = "sp1|1|" + "ab" * 32
    record = {"deposit": 0, "block": 129, "info": {"fields": [{"Raw70": "0x" + payload.encode().hex()}]}}
    assert decode_commitment_record(record) == (129, payload)
    assert decode_commitment_record(None) is None
    assert decode_commitment_record({"block": 1, "info": {"fields": []}}) is None
    assert decode_commitment_record({"block": 1, "info": {"fields": [{"Sha256": "0x00"}]}}) is None


def test_commitment_fields_accept_every_byte_encoding() -> None:
    assert commitment_fields_text([{"Raw3": [97, 98, 99]}]) == "abc"
    assert commitment_fields_text([{"Raw3": b"abc"}, {"Raw1": "0x64"}]) == "abcd"
    assert commitment_fields_text([{"Raw2": "0xfffe"}]) == "0xfffe"
    assert commitment_fields_text(["ResetBondsFlag"]) is None


@given(st.text(alphabet=st.characters(min_codepoint=32, max_codepoint=126), min_size=1, max_size=128))
def test_ascii_commitments_round_trip(payload: str) -> None:
    variant = f"Raw{len(payload)}"
    record = {"block": 7, "info": {"fields": [{variant: "0x" + payload.encode().hex()}]}}
    assert decode_commitment_record(record) == (7, payload)
