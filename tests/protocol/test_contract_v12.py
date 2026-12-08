"""Contract v1.2 wire additions: the trust statement, gamma linking and MCP results in the protocol, the period-0
anchor block, DEVICE_REFUSED and the public nonce path."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

import spare.protocol as protocol
from spare.protocol.attest import anchor_block
from spare.protocol.hub import PUBLIC_NONCE_PATH
from spare.protocol.renter import (
    ERROR_STATUS,
    LINK_PREFIX,
    DeviceList,
    ErrorCode,
    GammaLinkRequest,
    LeaseResult,
    link_message,
)
from spare.protocol.trust import TRUST_PREFIX, TrustInfo, parse_trust_message, trust_message

GATEWAY_KEY = "5FLSigC9HGRKVhB9FiEo4Y3koPsNmBmLJbpXg2mp1hXcS59Y"
BUYBACK = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
OWNER = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"


def test_trust_message_round_trip() -> None:
    message = trust_message(GATEWAY_KEY, BUYBACK, 7)
    assert message == f"{TRUST_PREFIX}:gateway_key:{GATEWAY_KEY}:buyback:{BUYBACK}:7"
    assert parse_trust_message(message) == (GATEWAY_KEY, BUYBACK, 7)
    assert parse_trust_message(trust_message(GATEWAY_KEY, "", 1)) == (GATEWAY_KEY, "", 1)  # no buyback coldkey


@pytest.mark.parametrize("message", [
    "spare-trust:nope",
    f"spare-trust:gateway_key:{GATEWAY_KEY}:buyback:{BUYBACK}:-1",
    f"spare-trust:gateway_key:{GATEWAY_KEY}:buyback:{BUYBACK}:+1",
    f"spare-trust:gateway_key:{GATEWAY_KEY}:buyback:{BUYBACK}:1 ",
    f"spare-trust:gateway_key:{GATEWAY_KEY}:buyback:{BUYBACK}:1234567890123",
    f"spare-trust:gateway_key:notanss58:buyback:{BUYBACK}:1",
    f"spare-trust:gateway_key:{GATEWAY_KEY}:buyback:0x{BUYBACK}:1",
    f"spare-trust:gateway:{GATEWAY_KEY}:buyback:{BUYBACK}:1",
    f"other-trust:gateway_key:{GATEWAY_KEY}:buyback:{BUYBACK}:1",
    f"spare-trust:gateway_key:{GATEWAY_KEY}:buyback:{BUYBACK}:1:extra",
])
def test_malformed_trust_messages(message: str) -> None:
    assert parse_trust_message(message) is None


def test_trust_info_names_the_owner_hotkey() -> None:
    info = TrustInfo(gateway_key=GATEWAY_KEY, buyback_coldkey=BUYBACK, owner_hotkey=OWNER, revision=1,
                     message=trust_message(GATEWAY_KEY, BUYBACK, 1), signature="ab" * 64)
    assert TrustInfo.model_validate_json(info.model_dump_json()).owner_hotkey == OWNER
    with pytest.raises(ValidationError):
        TrustInfo.model_validate({**info.model_dump(), "signature": "AB" * 64})
    with pytest.raises(ValidationError):
        TrustInfo.model_validate({**info.model_dump(), "gateway_hotkey": OWNER})  # unknown fields are refused


def test_gamma_link_message_and_models() -> None:
    assert link_message("acct_" + "1" * 16, "ab" * 16, 99) == f"{LINK_PREFIX}:acct_{'1' * 16}:{'ab' * 16}:99"
    assert LINK_PREFIX == "spare-link:v1"
    GammaLinkRequest(hotkey=OWNER, challenge="x", signature="cd" * 64)
    with pytest.raises(ValidationError):
        GammaLinkRequest(hotkey=OWNER, challenge="x", signature="cd" * 63)


def test_moved_models_are_exported_from_the_protocol_package() -> None:
    for name in ("TrustInfo", "trust_message", "parse_trust_message", "GammaChallenge", "GammaLinkRequest",
                 "GammaLink", "link_message", "DeviceList", "LeaseResult", "anchor_block"):
        assert name in protocol.__all__ and hasattr(protocol, name), name
    assert DeviceList(devices=[]).devices == [] and "footer" in LeaseResult.model_fields


def test_device_refused_is_a_502() -> None:
    assert ErrorCode.DEVICE_REFUSED.value == "device_refused"
    assert ERROR_STATUS[ErrorCode.DEVICE_REFUSED] == 502 and ERROR_STATUS[ErrorCode.DEVICE_LOST] == 410
    assert set(ERROR_STATUS) == set(ErrorCode)


@pytest.mark.parametrize(("period", "blocks", "expected"), [(0, 7200, 1), (0, 1, 1), (1, 1, 1), (1, 1800, 1800),
                                                            (3, 40, 120)])
def test_anchor_block(period: int, blocks: int, expected: int) -> None:
    """Period 0 anchors at block 1: the genesis block has no timestamp to check K_ser against."""
    assert anchor_block(period, blocks) == expected


def test_public_nonce_path() -> None:
    assert PUBLIC_NONCE_PATH == "/v1/nonce"
