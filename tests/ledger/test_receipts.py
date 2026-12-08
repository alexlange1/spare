"""Receipt verification: every check in spare.protocol.receipts, plus overlap detection."""

from __future__ import annotations

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from spare.crypto import p256
from spare.crypto.merkle import EMPTY_ROOT_HEX
from spare.ledger.receipts import (
    Overlap,
    ReceiptContext,
    find_overlaps,
    identity_key,
    next_receipt_problem,
    receipts_root,
    valid_prefix,
    verify_receipts,
)
from spare.protocol.ledger import LeafKind
from spare.protocol.receipts import Receipt, ReceiptKind
from spare.protocol.status import RejectReason

from .factory import (
    INTERVAL_MS,
    LEASE_ID,
    MINER,
    NONCE,
    OTHER_MINER,
    T0,
    TOL_MS,
    body,
    lease_leaf,
    phone,
    sign,
    stream,
)

PH = phone()


def ctx(**kw: object) -> ReceiptContext:
    base: dict[str, object] = dict(lease_id=LEASE_ID, device_pub=PH.device_pub, miner_hotkey=MINER,
                                   gateway_nonce=NONCE, start_ms=T0, end_ms=T0 + 1_900)
    base.update(kw)
    return ReceiptContext(**base)  # type: ignore[arg-type]


def check(receipts: list[Receipt], c: ReceiptContext | None = None, spki: bytes = PH.spki):
    return verify_receipts(receipts, spki, c or ctx(), INTERVAL_MS, TOL_MS)


def replace(r: Receipt, **changes: object) -> Receipt:
    """Re-sign a receipt with changed body fields (a well-formed but wrong receipt)."""
    return sign(PH, r.body.model_copy(update=changes))


def test_valid_stream_passes() -> None:
    rs = stream(PH, 3)
    ok, reasons, last = check(rs)
    assert ok and reasons == ()
    assert last == rs[-1].body.served_ms


def test_empty_stream_is_valid_and_bills_nothing() -> None:
    assert check([]) == (True, (), 0)
    leaf_ctx = ctx(billed_ms=0, receipts_root=EMPTY_ROOT_HEX, receipt_count=0)
    assert check([], leaf_ctx).ok


def test_start_only_stream() -> None:
    rs = stream(PH, 0, end=False)
    assert check(rs) == (True, (), 0)


def test_open_stream_without_end_is_valid() -> None:
    rs = stream(PH, 2, end=False)
    assert check(rs).ok


@pytest.mark.parametrize("field", ["lease_id", "miner_hotkey", "gateway_nonce", "device_pub"])
def test_binding_mismatch_is_rejected(field: str) -> None:
    value = {"lease_id": "ls_" + "cd" * 12, "miner_hotkey": OTHER_MINER, "gateway_nonce": "22" * 32,
             "device_pub": "33" * 32}[field]
    rs = stream(PH, 2)
    rs[1] = replace(rs[1], **{field: value})
    verdict = check(rs)
    assert not verdict.ok and verdict.reasons[0] is RejectReason.RECEIPT_BINDING
    assert verdict.last_valid_served_ms == 0


def test_tampered_body_fails_signature() -> None:
    rs = stream(PH, 3)
    rs[2] = Receipt(body=rs[2].body.model_copy(update={"served_ms": rs[2].body.served_ms + 1}), sig=rs[2].sig)
    verdict = check(rs)
    assert verdict.reasons == (RejectReason.RECEIPT_SIG,)
    assert verdict.last_valid_served_ms == rs[1].body.served_ms


def test_signature_by_other_phone_fails() -> None:
    other = phone(b"phone-2")
    rs = stream(PH, 2)
    rs[1] = Receipt(body=rs[1].body, sig=sign(other, rs[1].body).sig)
    assert check(rs).reasons == (RejectReason.RECEIPT_SIG,)


def test_identity_key_must_match_device_pub() -> None:
    other = phone(b"phone-2")
    assert check(stream(PH, 1), spki=other.spki).reasons == (RejectReason.RECEIPT_BINDING,)


def test_non_p256_identity_key_is_rejected() -> None:
    from cryptography.hazmat.primitives.asymmetric import ec

    p384 = ec.generate_private_key(ec.SECP384R1()).public_key()
    assert check(stream(PH, 1), spki=p256.spki_der_of(p384)).reasons == (RejectReason.RECEIPT_SIG,)
    assert check(stream(PH, 1), spki=b"garbage").reasons == (RejectReason.RECEIPT_SIG,)


def test_seq_gap_is_rejected() -> None:
    rs = stream(PH, 3)
    del rs[2]
    verdict = check(rs)
    assert verdict.reasons == (RejectReason.RECEIPT_SEQ,)
    assert verdict.last_valid_served_ms == rs[1].body.served_ms


def test_start_must_be_first() -> None:
    rs = stream(PH, 2)
    rs[0] = replace(rs[0], kind=ReceiptKind.TICK)
    assert check(rs).reasons == (RejectReason.RECEIPT_SEQ,)


def test_second_start_is_rejected() -> None:
    rs = stream(PH, 2)
    rs[1] = replace(rs[1], kind=ReceiptKind.START)
    assert check(rs).reasons == (RejectReason.RECEIPT_SEQ,)


def test_nothing_after_end() -> None:
    rs = stream(PH, 1)
    end = rs[-1].body
    rs.append(sign(PH, body(PH, end.seq + 1, ReceiptKind.TICK, end.t_ms + 10, end.served_ms)))
    verdict = check(rs, ctx(end_ms=T0 + 5_000))
    assert verdict.reasons == (RejectReason.RECEIPT_SEQ,)
    assert verdict.last_valid_served_ms == end.served_ms


@pytest.mark.parametrize("t_ms", [T0 - TOL_MS - 1, T0 + 1_900 + TOL_MS + 1])
def test_receipt_time_outside_lease_window(t_ms: int) -> None:
    rs = [sign(PH, body(PH, 0, ReceiptKind.START, t_ms, 0))]
    assert check(rs).reasons == (RejectReason.RECEIPT_TIME,)


@pytest.mark.parametrize("t_ms", [T0 - TOL_MS, T0 + 1_900 + TOL_MS])
def test_receipt_time_at_tolerance_edge_passes(t_ms: int) -> None:
    rs = [sign(PH, body(PH, 0, ReceiptKind.START, t_ms, 0))]
    assert check(rs).ok


def test_time_going_backwards_is_rejected() -> None:
    rs = stream(PH, 2)
    rs[2] = replace(rs[2], t_ms=rs[1].body.t_ms - 1)
    assert check(rs).reasons == (RejectReason.RECEIPT_TIME,)


def test_tick_gap_limit_is_one_and_a_half_intervals() -> None:
    start = sign(PH, body(PH, 0, ReceiptKind.START, T0 + 100, 0))
    on_edge = sign(PH, body(PH, 1, ReceiptKind.TICK, T0 + 100 + 750, 750))
    assert check([start, on_edge]).ok
    too_late = sign(PH, body(PH, 1, ReceiptKind.TICK, T0 + 100 + 751, 751))
    assert check([start, too_late]).reasons == (RejectReason.RECEIPT_TIME,)


def test_served_must_not_decrease() -> None:
    rs = stream(PH, 3)
    rs[2] = replace(rs[2], served_ms=rs[1].body.served_ms - 1)
    assert check(rs).reasons == (RejectReason.RECEIPT_TIME,)


def test_served_bounded_by_elapsed_plus_tolerance() -> None:
    start = sign(PH, body(PH, 0, ReceiptKind.START, T0 + 100, 0))
    elapsed = 500
    ok_tick = sign(PH, body(PH, 1, ReceiptKind.TICK, T0 + 100 + elapsed, elapsed + TOL_MS))
    assert check([start, ok_tick]).ok
    bad_tick = sign(PH, body(PH, 1, ReceiptKind.TICK, T0 + 100 + elapsed, elapsed + TOL_MS + 1))
    assert check([start, bad_tick]).reasons == (RejectReason.RECEIPT_TIME,)


def test_start_served_must_be_within_tolerance() -> None:
    assert not check([sign(PH, body(PH, 0, ReceiptKind.START, T0 + 100, TOL_MS + 1))]).ok


def test_leaf_level_checks() -> None:
    rs = stream(PH, 3)
    leaf = lease_leaf(PH, rs)
    assert verify_receipts(rs, PH.spki, leaf, INTERVAL_MS, TOL_MS).ok

    count_off = leaf.model_copy(update={"receipt_count": leaf.receipt_count + 1})
    assert verify_receipts(rs, PH.spki, count_off, INTERVAL_MS, TOL_MS).reasons == (RejectReason.RECEIPT_ROOT,)
    root_off = leaf.model_copy(update={"receipts_root": "00" * 32})
    assert verify_receipts(rs, PH.spki, root_off, INTERVAL_MS, TOL_MS).reasons == (RejectReason.RECEIPT_ROOT,)
    # Served subset with a missing receipt: count and root both catch it (reported once), and the billed
    # time now exceeds what the shorter prefix proves.
    short = verify_receipts(rs[:-1], PH.spki, leaf, INTERVAL_MS, TOL_MS)
    assert short.reasons == (RejectReason.RECEIPT_ROOT, RejectReason.RECEIPT_BILLED)


def test_billed_beyond_last_served_is_rejected() -> None:
    rs = stream(PH, 3)
    last = rs[-1].body.served_ms
    c = ctx(billed_ms=last + 1, receipts_root=receipts_root(rs), receipt_count=len(rs))
    verdict = check(rs, c)
    assert verdict.reasons == (RejectReason.RECEIPT_BILLED,)
    assert check(rs, ctx(billed_ms=last, receipts_root=receipts_root(rs), receipt_count=len(rs))).ok


def test_adjustment_leaf_accepts_no_receipts() -> None:
    from spare.ledger.leaves import build_adjustment_leaf

    adj = build_adjustment_leaf(lease_leaf(PH), period=lease_leaf(PH).period, adj_seq=1, amount_uusd=-1)
    assert adj.kind is LeafKind.ADJUSTMENT
    assert verify_receipts([], PH.spki, adj, INTERVAL_MS, TOL_MS).ok
    assert not verify_receipts(stream(PH, 1), PH.spki, adj, INTERVAL_MS, TOL_MS).ok


def test_receipts_root_is_in_seq_order() -> None:
    rs = stream(PH, 3)
    assert receipts_root(rs) == receipts_root(list(reversed(rs)))
    assert receipts_root([]) == EMPTY_ROOT_HEX


def test_bad_parameters_raise() -> None:
    with pytest.raises(ValueError):
        valid_prefix(stream(PH, 1), PH.spki, ctx(), 0, TOL_MS)
    with pytest.raises(ValueError):
        valid_prefix(stream(PH, 1), PH.spki, ctx(), INTERVAL_MS, -1)


@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    gaps=st.lists(st.integers(min_value=0, max_value=3 * INTERVAL_MS // 2), min_size=0, max_size=8),
    served_frac=st.lists(st.integers(min_value=0, max_value=100), min_size=8, max_size=8),
    cut=st.integers(min_value=0, max_value=9),
)
def test_property_valid_streams_verify_and_truncation_is_a_prefix(
    gaps: list[int], served_frac: list[int], cut: int
) -> None:
    start_t = T0 + 50
    rs = [sign(PH, body(PH, 0, ReceiptKind.START, start_t, 0))]
    t, served = start_t, 0
    for i, gap in enumerate(gaps, start=1):
        t += gap
        served = max(served, (t - start_t) * served_frac[i - 1] // 100)
        rs.append(sign(PH, body(PH, i, ReceiptKind.TICK, t, served)))
    c = ctx(end_ms=t + 1)
    verdict = check(rs, c)
    assert verdict.ok and verdict.last_valid_served_ms == served

    prefix = valid_prefix(rs[: cut + 1], PH.spki, c, INTERVAL_MS, TOL_MS)
    assert list(prefix.receipts) == rs[: cut + 1] and prefix.reasons == ()

    if len(rs) > 1:
        broken = rs[:1] + rs[2:]  # drop seq 1: everything from there on is cut
        cut_prefix = valid_prefix(broken, PH.spki, c, INTERVAL_MS, TOL_MS)
        assert cut_prefix.receipts == (rs[0],)


# ---- overlaps ----------------------------------------------------------------------------------


def leaf_at(start_ms: int, end_ms: int, lease_id: str, seed: bytes = b"phone-1"):
    ph = phone(seed)
    rs = [sign(ph, body(ph, 0, ReceiptKind.START, start_ms, 0, lease_id=lease_id))]
    return lease_leaf(ph, rs, start_ms=start_ms, end_ms=end_ms, lease_id=lease_id)


def test_no_overlap_for_touching_leases() -> None:
    a = leaf_at(T0, T0 + 1_000, "ls_" + "01" * 12)
    b = leaf_at(T0 + 1_000, T0 + 1_900, "ls_" + "02" * 12)
    assert find_overlaps([a, b]) == []


def test_overlap_is_reported() -> None:
    a = leaf_at(T0, T0 + 1_000, "ls_" + "01" * 12)
    b = leaf_at(T0 + 999, T0 + 1_900, "ls_" + "02" * 12)
    assert find_overlaps([b, a]) == [Overlap(a.device_pub, a.lease_id, b.lease_id)]


def test_overlap_only_within_one_device_and_duplicates_count_once() -> None:
    a = leaf_at(T0, T0 + 1_000, "ls_" + "01" * 12)
    b = leaf_at(T0 + 10, T0 + 1_900, "ls_" + "02" * 12, seed=b"phone-2")
    assert find_overlaps([a, b, a]) == []


def test_contained_lease_overlaps_the_long_one() -> None:
    long = leaf_at(T0, T0 + 1_900, "ls_" + "01" * 12)
    short1 = leaf_at(T0 + 100, T0 + 200, "ls_" + "02" * 12)
    short2 = leaf_at(T0 + 300, T0 + 400, "ls_" + "03" * 12)
    found = find_overlaps([short2, long, short1])
    assert [(o.first_lease_id, o.second_lease_id) for o in found] == [
        (long.lease_id, short1.lease_id),
        (long.lease_id, short2.lease_id),
    ]


def test_adjustments_are_ignored_for_overlap() -> None:
    from spare.ledger.leaves import build_adjustment_leaf

    a = leaf_at(T0, T0 + 1_000, "ls_" + "01" * 12)
    adj = build_adjustment_leaf(a, period=a.period, adj_seq=1, amount_uusd=0)
    assert find_overlaps([a, adj]) == []


# ---- incremental checks (the gateway, one receipt as it arrives) ---------------------------------------------

_STREAM = stream(PH, 6)
_FORGED = [sign(phone(b"phone-2"), r.body) for r in _STREAM]  # right bodies, another phone's signatures
_LATE = [sign(PH, body(PH, r.body.seq, r.body.kind, r.body.t_ms + 5 * INTERVAL_MS, r.body.served_ms))
         for r in _STREAM]  # too long after the previous receipt


@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(st.tuples(st.integers(0, len(_STREAM) - 1), st.sampled_from(["ok", "forged", "late"])),
                max_size=24))
def test_incremental_checks_accept_what_the_full_walk_accepts(arrivals: list[tuple[int, str]]) -> None:
    """ROB-16: the gateway checks each arriving receipt only against the last accepted one. Over any arrival order,
    with repeats and bad receipts, it accepts exactly what re-walking every stored receipt would accept."""
    key = identity_key(PH.spki, PH.device_pub)
    assert not isinstance(key, RejectReason)
    c = ctx(end_ms=T0 + 10_000)
    incremental: dict[int, Receipt] = {}
    walked: dict[int, Receipt] = {}
    for index, variant in arrivals:
        receipt = {"ok": _STREAM, "forged": _FORGED, "late": _LATE}[variant][index]
        seq = receipt.body.seq
        if seq not in incremental and next_receipt_problem(
                receipt, incremental.get(len(incremental) - 1), incremental.get(0), key, c, INTERVAL_MS,
                TOL_MS) is None:
            incremental[seq] = receipt
        ordered = [walked[s] for s in sorted(walked) if s < seq] + [receipt]
        if seq not in walked and len(valid_prefix(ordered, PH.spki, c, INTERVAL_MS, TOL_MS).receipts) == len(ordered):
            walked[seq] = receipt
        assert incremental == walked


def test_identity_key_names_why_no_receipt_can_verify() -> None:
    assert identity_key(b"not a key", PH.device_pub) is RejectReason.RECEIPT_SIG
    assert identity_key(phone(b"phone-2").spki, PH.device_pub) is RejectReason.RECEIPT_BINDING
