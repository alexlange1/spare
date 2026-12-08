from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from spare.attestation import cbor, der
from spare.attestation.record import (
    KNOWN_ATTESTATION_VERSIONS,
    KmSecurityLevel,
    RecordError,
    VerifiedBootState,
    parse_attestation_application_id,
    parse_key_description,
    parse_provisioning_info,
    protocol_security_level,
)
from spare.protocol.devices import SecurityLevel


def _rot(*, fields: int = 4, locked: bytes = b"\xff", state: int = 0) -> bytes:
    items = [der.encode_octets(b"k" * 32), bytes([0x01, 0x01]) + locked, der.encode_int(state, enumerated=True)]
    if fields == 4:
        items.append(der.encode_octets(b"h" * 32))
    return der.encode_sequence(items)


def _kd(version: int, *, hw: list[tuple[int, bytes]] | None = None, sw: list[tuple[int, bytes]] | None = None,
        sort: bool = True, challenge: bytes = b"chal") -> bytes:
    def auth(entries: list[tuple[int, bytes]]) -> bytes:
        ordered = sorted(entries, key=lambda e: e[0]) if sort else entries
        return der.encode_sequence(der.encode_explicit(t, v) for t, v in ordered)

    rot_fields = 3 if version in (1, 2) else 4
    default_hw = [(1, der.encode_set([der.encode_int(2)])), (2, der.encode_int(3)), (10, der.encode_int(1)),
                  (702, der.encode_int(0)), (704, _rot(fields=rot_fields)), (706, der.encode_int(202611))]
    return der.encode_sequence([
        der.encode_int(version), der.encode_int(1, enumerated=True), der.encode_int(version),
        der.encode_int(1, enumerated=True), der.encode_octets(challenge), der.encode_octets(b""),
        auth(sw or [(701, der.encode_int(1_700_000_000_000))]), auth(hw if hw is not None else default_hw)])


@pytest.mark.parametrize("version", sorted(KNOWN_ATTESTATION_VERSIONS))
def test_every_known_version_parses(version: int) -> None:
    kd = parse_key_description(_kd(version))
    assert kd.attestation_version == version and kd.known_version
    assert kd.attestation_security_level == KmSecurityLevel.TRUSTED_ENVIRONMENT
    assert kd.challenge == b"chal" and kd.unique_id == b""
    hw = kd.hardware_enforced
    assert hw.purpose == {2} and hw.algorithm == 3 and hw.ec_curve == 1 and hw.origin == 0
    assert hw.os_patch_level == 202611
    rot = kd.root_of_trust
    assert rot is not None and rot.device_locked and rot.state is VerifiedBootState.VERIFIED
    assert (rot.verified_boot_hash is None) == (version in (1, 2))
    assert kd.software_enforced.creation_date_time == 1_700_000_000_000
    assert kd.unknown_tags == () and kd.tags_in_order


def test_unknown_version_is_parsed_and_flagged() -> None:
    kd = parse_key_description(_kd(600))
    assert not kd.known_version


def test_unknown_tags_kept_as_raw_bytes() -> None:
    raw = der.encode_octets(b"future")
    kd = parse_key_description(_kd(500, hw=[(725, raw), (2, der.encode_int(3))], sw=[(9999, der.encode_null())]))
    assert kd.unknown_tags == (725, 9999)
    assert kd.hardware_enforced.unknown_tags[725] == raw
    assert kd.hardware_enforced.algorithm == 3


def test_out_of_order_tags_tolerated_and_flagged() -> None:
    kd = parse_key_description(_kd(300, hw=[(706, der.encode_int(202401)), (2, der.encode_int(3))], sort=False))
    assert not kd.tags_in_order
    assert kd.hardware_enforced.os_patch_level == 202401


def test_non_der_boolean_tolerated_and_flagged() -> None:
    kd = parse_key_description(_kd(400, hw=[(704, _rot(locked=b"\x01"))]))
    assert kd.root_of_trust is not None and kd.root_of_trust.device_locked and not kd.root_of_trust.strict_boolean


def test_unknown_boot_state_has_no_enum() -> None:
    kd = parse_key_description(_kd(400, hw=[(704, _rot(state=7))]))
    assert kd.root_of_trust is not None and kd.root_of_trust.state is None


def test_authorization_prefers_hardware_then_software() -> None:
    kd = parse_key_description(_kd(2, hw=[(2, der.encode_int(3))],
                                   sw=[(706, der.encode_int(201807)), (705, der.encode_int(80100))]))
    assert kd.authorization("os_patch_level") == 201807
    assert kd.authorization("algorithm") == 3
    assert kd.authorization("no_auth_required") is False
    with pytest.raises(KeyError):
        kd.authorization("not_a_field")
    with pytest.raises(KeyError):
        kd.id_text("os_version")


def test_id_text_decodes_hardware_ids_only() -> None:
    kd = parse_key_description(_kd(300, hw=[(717, der.encode_octets(b"Pixel 8a")), (716, der.encode_octets(b"\xff"))],
                                   sw=[(710, der.encode_octets(b"google"))]))
    assert kd.id_text("attestation_id_model") == "Pixel 8a"
    assert kd.id_text("attestation_id_manufacturer") == "�"
    assert kd.id_text("attestation_id_brand") is None


@pytest.mark.parametrize("data", [
    der.encode_sequence([der.encode_int(1)] * 7),  # 7 fields
    der.encode_sequence([der.encode_int(1)] * 9),  # 9 fields
    der.encode_int(3),  # not a SEQUENCE
    b"\x30\x80",  # broken DER
])
def test_malformed_key_descriptions(data: bytes) -> None:
    with pytest.raises(RecordError):
        parse_key_description(data)


@pytest.mark.parametrize("hw", [
    [(2, der.encode_octets(b"x"))],  # wrong type for a known tag
    [(2, der.encode_int(3)), (2, der.encode_int(3))],  # repeated tag
    [(704, der.encode_sequence([der.encode_octets(b""), der.encode_bool(True)]))],  # 2-field RootOfTrust
    [(503, der.encode_int(1))],  # NULL tag with a value
])
def test_bad_authorization_lists(hw: list[tuple[int, bytes]]) -> None:
    with pytest.raises(RecordError):
        parse_key_description(_kd(400, hw=hw, sort=False))


def test_non_context_entry_rejected() -> None:
    bad_list = der.encode_sequence([der.encode_int(1)])
    data = der.encode_sequence([der.encode_int(400), der.encode_int(1, enumerated=True), der.encode_int(400),
                                der.encode_int(1, enumerated=True), der.encode_octets(b""), der.encode_octets(b""),
                                bad_list, der.encode_sequence([])])
    with pytest.raises(RecordError, match="context"):
        parse_key_description(data)


def test_attestation_application_id() -> None:
    pkg = der.encode_sequence([der.encode_octets(b"network.spare.agent"), der.encode_int(7)])
    raw = der.encode_sequence([der.encode_set([pkg]), der.encode_set([der.encode_octets(b"\x11" * 32)])])
    app = parse_attestation_application_id(raw)
    assert app.package_names == {"network.spare.agent"} and app.packages[0].version == 7
    assert app.signature_digests == {b"\x11" * 32}
    with pytest.raises(RecordError):
        parse_attestation_application_id(der.encode_sequence([der.encode_set([])]))
    with pytest.raises(RecordError):
        parse_attestation_application_id(der.encode_sequence([der.encode_set([der.encode_sequence([])]),
                                                              der.encode_set([])]))
    with pytest.raises(RecordError):
        parse_attestation_application_id(b"\x04\x00")


def test_provisioning_info_documented_keys() -> None:
    info = parse_provisioning_info(cbor.encode({1: 32, 2: True, 3: "Google", 4: "TEE", 6: False, 7: 202611,
                                                8: "green"}))
    assert info.certs_issued == 32 and info.validated_attested_entity == "TEE" and info.is_lost_device is False
    assert info.system_patch_level == 202611 and info.vb_state == "green" and info.other_keys == {2, 3}


@pytest.mark.parametrize("payload", [
    cbor.encode({1: -1}), cbor.encode({1: 2**31}), cbor.encode({1: True}), cbor.encode({6: 1}),
    cbor.encode({4: 1}), cbor.encode([1, 2]), b"\xff",
])
def test_provisioning_info_rejects(payload: bytes) -> None:
    with pytest.raises(RecordError):
        parse_provisioning_info(payload)


def test_protocol_security_level_mapping() -> None:
    assert protocol_security_level(1) is SecurityLevel.TEE
    assert protocol_security_level(2) is SecurityLevel.STRONGBOX
    assert protocol_security_level(0) is SecurityLevel.SOFTWARE
    assert protocol_security_level(9) is None


@settings(max_examples=300, deadline=None)
@given(st.binary(max_size=400))
def test_fuzz_key_description_only_record_errors(data: bytes) -> None:
    try:
        parse_key_description(data)
    except RecordError:
        pass


@settings(max_examples=200, deadline=None)
@given(st.lists(st.tuples(st.integers(min_value=0, max_value=3000), st.integers(min_value=-5, max_value=10**6)),
                max_size=12, unique_by=lambda t: t[0]))
def test_fuzz_authorization_lists_parse_or_fail_cleanly(entries: list[tuple[int, int]]) -> None:
    hw = [(tag, der.encode_int(value)) for tag, value in entries]
    try:
        kd = parse_key_description(_kd(400, hw=hw, sort=False))
    except RecordError:
        return
    assert set(kd.unknown_tags) <= {tag for tag, _ in entries}
