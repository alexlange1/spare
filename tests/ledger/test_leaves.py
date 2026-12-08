"""Leaf building: billing, roots, pseudonyms and adjustments."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import replace

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from spare.crypto.canonical import dumps
from spare.crypto.merkle import EMPTY_ROOT_HEX, MerkleError, merkle_root_hex
from spare.ledger import LeafBuildError
from spare.ledger.leaves import (
    Candidate,
    available_root,
    billed_amount_uusd,
    build_adjustment_leaf,
    build_lease_leaf,
    candidates_root,
    iso_week,
    payment_ref,
    renter_pseudonym,
)
from spare.ledger.receipts import receipts_root, verify_receipts
from spare.protocol.ledger import AvailableEntry, LeafKind, Rail
from spare.protocol.receipts import ReceiptKind
from spare.protocol.status import RejectReason

from .factory import (
    INTERVAL_MS,
    PEPPER,
    PERIOD_MS,
    PRICE,
    T0,
    TOL_MS,
    body,
    facts,
    lease_leaf,
    phone,
    sign,
    stream,
)

PH = phone()


def build(f, receipts):
    return build_lease_leaf(f, receipts, identity_spki_der=PH.spki, pepper=PEPPER, period_ms=PERIOD_MS,
                            receipt_interval_ms=INTERVAL_MS, tolerance_ms=TOL_MS)


def test_full_lease_leaf() -> None:
    rs = stream(PH, 3)
    built = build(facts(PH), list(reversed(rs)))
    leaf = built.leaf
    assert built.receipts == tuple(rs) and built.dropped_reasons == ()
    assert leaf.kind is LeafKind.LEASE and leaf.adj_seq == 0 and leaf.ref_period is None
    assert leaf.billed_ms == 1_700  # served by END < metered 1_900
    assert leaf.amount_uusd == 1_700 * PRICE // 60_000 == 850
    assert leaf.period == (T0 + 1_900) // PERIOD_MS
    assert leaf.receipt_count == 5  # START, 3 TICKs, END
    assert leaf.receipts_root == merkle_root_hex([dumps(r) for r in rs])
    assert leaf.candidate_count == 2
    assert leaf.candidates_root == candidates_root(facts(PH).candidates)
    assert verify_receipts(built.receipts, PH.spki, leaf, INTERVAL_MS, TOL_MS).ok


def test_metered_time_caps_billing() -> None:
    leaf = build(facts(PH, metered_ms=1_000), stream(PH, 3)).leaf
    assert leaf.billed_ms == 1_000
    assert leaf.amount_uusd == 500


def test_no_receipts_bills_nothing() -> None:
    leaf = build(facts(PH), []).leaf
    assert (leaf.billed_ms, leaf.amount_uusd, leaf.receipt_count) == (0, 0, 0)
    assert leaf.receipts_root == EMPTY_ROOT_HEX


def test_start_only_bills_nothing() -> None:
    leaf = build(facts(PH), stream(PH, 0, end=False)).leaf
    assert leaf.billed_ms == 0 and leaf.receipt_count == 1


def test_invalid_tail_is_dropped_and_billing_stops_there() -> None:
    rs = stream(PH, 3)
    rs[2] = sign(PH, rs[2].body.model_copy(update={"served_ms": 0}))  # served goes backwards
    built = build(facts(PH), rs)
    assert built.receipts == tuple(rs[:2])
    assert built.dropped_reasons == (RejectReason.RECEIPT_TIME,)
    assert built.leaf.billed_ms == rs[1].body.served_ms
    assert verify_receipts(built.receipts, PH.spki, built.leaf, INTERVAL_MS, TOL_MS).ok


def test_lease_spanning_a_boundary_goes_to_its_end_period() -> None:
    rs = [sign(PH, body(PH, 0, ReceiptKind.START, T0 + 1_500, 0))]
    leaf = build(facts(PH, start_ms=T0 + 1_500, end_ms=T0 + 2_100), rs).leaf
    assert leaf.period == T0 // PERIOD_MS + 1


def test_metered_beyond_duration_is_refused() -> None:
    with pytest.raises(LeafBuildError):
        build(facts(PH, metered_ms=5_000), stream(PH, 1))
    with pytest.raises(LeafBuildError):
        build(facts(PH, metered_ms=-1), stream(PH, 1))


def test_bad_period_ms_and_short_pepper_are_refused() -> None:
    with pytest.raises(LeafBuildError):
        build_lease_leaf(facts(PH), [], identity_spki_der=PH.spki, pepper=PEPPER, period_ms=0,
                         receipt_interval_ms=INTERVAL_MS, tolerance_ms=TOL_MS)
    with pytest.raises(LeafBuildError):
        build_lease_leaf(facts(PH), [], identity_spki_der=PH.spki, pepper=b"short", period_ms=PERIOD_MS,
                         receipt_interval_ms=INTERVAL_MS, tolerance_ms=TOL_MS)


def test_invalid_facts_become_leaf_build_errors() -> None:
    bad = replace(facts(PH), demand_class="x" * 200)
    with pytest.raises(LeafBuildError):
        build(bad, [])
    dup = replace(facts(PH), candidates=(Candidate(PH.device_pub, 1), Candidate(PH.device_pub, 1)))
    with pytest.raises(LeafBuildError):
        build(dup, [])


# ---- pseudonyms ----------------------------------------------------------------------------------


def test_iso_week_boundaries() -> None:
    assert iso_week(T0) == "2026-W50"
    assert iso_week(1_798_761_600_000) == "2026-W53"  # 2027-01-01 is in 2026's week 53
    assert iso_week(1_799_020_800_000) == "2027-W01"  # Monday 2027-01-04
    assert iso_week(1_799_020_800_000 - 1) == "2026-W53"


def test_renter_pseudonym_is_hmac_over_ref_and_week() -> None:
    expected = hmac.new(PEPPER, b"acct_1" + b"2026-W50", hashlib.sha256).hexdigest()
    assert renter_pseudonym(PEPPER, "acct_1", T0) == expected
    same_week = T0 + 3 * 86_400_000
    next_week = T0 + 7 * 86_400_000
    assert renter_pseudonym(PEPPER, "acct_1", same_week) == expected
    assert renter_pseudonym(PEPPER, "acct_1", next_week) != expected
    assert renter_pseudonym(PEPPER + b"x", "acct_1", T0) != expected


def test_payment_ref_is_hmac_over_rail_and_ref() -> None:
    expected = hmac.new(PEPPER, b"card:cs_test_1", hashlib.sha256).hexdigest()
    assert payment_ref(PEPPER, Rail.CARD, "cs_test_1") == expected
    assert payment_ref(PEPPER, Rail.GAMMA, "cs_test_1") != expected


def test_leaf_carries_pseudonyms_of_its_end_week() -> None:
    leaf = lease_leaf(PH)
    assert leaf.renter == renter_pseudonym(PEPPER, "acct_0123456789abcdef", T0 + 1_900)
    assert leaf.payment_ref == payment_ref(PEPPER, Rail.FAKE, "tu_00000000000000aa")


# ---- set roots -----------------------------------------------------------------------------------


def test_available_and_candidate_roots_are_order_independent() -> None:
    pubs = [phone(bytes([i])).device_pub for i in range(5)]
    available = [AvailableEntry(p, 1_000 * i, i, i // 2) for i, p in enumerate(pubs)]
    assert available_root(available) == available_root(reversed(available))
    assert available_root(available) == merkle_root_hex(sorted(
        f"{e.device_pub}|{e.admitted_ms}|{e.leases}|{e.failures}".encode() for e in available))
    assert available_root([]) == EMPTY_ROOT_HEX
    cands = [Candidate(p, i) for i, p in enumerate(pubs)]
    entries = sorted(f"{c.device_pub}|{c.idle_since_ms}".encode() for c in cands)
    assert candidates_root(cands) == merkle_root_hex(entries)
    with pytest.raises(MerkleError):
        available_root([available[0], available[0]])


# ---- adjustments ---------------------------------------------------------------------------------


def test_adjustment_leaf() -> None:
    original = lease_leaf(PH)
    adj = build_adjustment_leaf(original, period=original.period + 3, adj_seq=1, amount_uusd=-400)
    assert adj.kind is LeafKind.ADJUSTMENT
    assert (adj.adj_seq, adj.ref_period, adj.period) == (1, original.period, original.period + 3)
    assert (adj.billed_ms, adj.receipt_count, adj.receipts_root) == (0, 0, EMPTY_ROOT_HEX)
    assert adj.amount_uusd == -400
    assert (adj.lease_id, adj.device_pub, adj.renter, adj.payment_ref) == (
        original.lease_id, original.device_pub, original.renter, original.payment_ref)


def test_adjustments_cannot_refund_more_than_charged() -> None:
    original = lease_leaf(PH)  # 850 uusd
    build_adjustment_leaf(original, period=original.period, adj_seq=2, amount_uusd=-350, already_adjusted_uusd=-500)
    with pytest.raises(LeafBuildError):
        build_adjustment_leaf(original, period=original.period, adj_seq=2, amount_uusd=-351,
                              already_adjusted_uusd=-500)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"amount_uusd": 1},
        {"amount_uusd": -1, "already_adjusted_uusd": 1},
        {"amount_uusd": -1, "adj_seq": 0},
        {"amount_uusd": -1, "period_offset": -1},
    ],
)
def test_bad_adjustments_are_refused(kwargs: dict[str, int]) -> None:
    original = lease_leaf(PH)
    offset = kwargs.pop("period_offset", 0)
    args = {"adj_seq": 1, **kwargs}
    with pytest.raises(LeafBuildError):
        build_adjustment_leaf(original, period=original.period + offset, **args)


def test_adjustment_of_adjustment_is_refused() -> None:
    original = lease_leaf(PH)
    adj = build_adjustment_leaf(original, period=original.period, adj_seq=1, amount_uusd=-1)
    with pytest.raises(LeafBuildError):
        build_adjustment_leaf(adj, period=original.period, adj_seq=2, amount_uusd=-1)


# ---- properties ----------------------------------------------------------------------------------


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    ticks=st.integers(min_value=0, max_value=3),
    metered=st.integers(min_value=0, max_value=1_900),
    price=st.integers(min_value=0, max_value=10_000_000),
)
def test_property_billing_formula(ticks: int, metered: int, price: int) -> None:
    rs = stream(PH, ticks)
    leaf = build(facts(PH, metered_ms=metered, price=price), rs).leaf
    served = rs[-1].body.served_ms
    assert leaf.billed_ms == min(metered, served)
    assert leaf.amount_uusd == billed_amount_uusd(leaf.billed_ms, price) == leaf.billed_ms * price // 60_000
    assert leaf.receipts_root == receipts_root(rs)
