"""Period files: building, signing, hash chaining and verification."""

from __future__ import annotations

import random

import pytest
from bittensor.keyfiles import Keypair

from spare.crypto import sr25519
from spare.crypto.canonical import dumps, hash_canonical
from spare.crypto.merkle import EMPTY_ROOT_HEX, merkle_root_hex
from spare.ledger import PeriodBuildError
from spare.ledger.leaves import available_root, build_adjustment_leaf
from spare.ledger.period import (
    PeriodBuilder,
    leaves_root,
    order_leaves,
    period_bounds,
    revenue_by_rail,
    revenue_matches,
    verify_period_file,
)
from spare.protocol.common import ZERO_HASH
from spare.protocol.ledger import (
    AvailableEntry,
    BuybackRef,
    DemandStat,
    PeriodFile,
    Rail,
    header_sig_preimage,
    leaf_sort_key,
)
from spare.protocol.receipts import ReceiptKind
from spare.protocol.status import PeriodVerdict

from .factory import MINER, PERIOD_MS, T0, body, lease_leaf, phone, sign

GATEWAY = Keypair.create_from_uri("//Spare/Gateway")
OTHER = Keypair.create_from_uri("//Bob")
P = T0 // PERIOD_MS
NETUID = 2


def leaves_for_period(n: int, period: int = P):
    out = []
    for i in range(n):
        ph = phone(b"phone-%d" % i)
        lid = "ls_%024x" % (0xF0 - i)  # descending ids so input order is not the sort order
        start = period * PERIOD_MS + 10 * i
        rs = [
            sign(ph, body(ph, 0, ReceiptKind.START, start + 5, 0, lease_id=lid)),
            sign(ph, body(ph, 1, ReceiptKind.TICK, start + 55, 50, lease_id=lid)),
            sign(ph, body(ph, 2, ReceiptKind.END, start + 95, 90, lease_id=lid)),
        ]
        out.append(lease_leaf(ph, rs, start_ms=start, end_ms=start + 100, lease_id=lid))
    return out


@pytest.fixture
def builder() -> PeriodBuilder:
    return PeriodBuilder(netuid=NETUID, period_ms=PERIOD_MS, signer=GATEWAY)


def test_build_and_verify(builder: PeriodBuilder) -> None:
    leaves = leaves_for_period(3)
    pf = builder.build(
        P, leaves, ZERO_HASH,
        demand={"pixel-8a": DemandStat(served_renters=1, unmet_renters=0)},
        demand_window={"pixel-8a": DemandStat(served_renters=4, unmet_renters=2)},
        available=[AvailableEntry(lf.device_pub, PERIOD_MS - 7, leases=1) for lf in leaves], up_ms=PERIOD_MS - 7,
        buybacks=[BuybackRef(block=9, extrinsic_index=1, hotkey=MINER, amount_rao=5, first_period=P - 3,
                             last_period=P - 1),
                  BuybackRef(block=3, extrinsic_index=0, hotkey=MINER, amount_rao=7, first_period=P - 1,
                             last_period=P - 1)],
        gamma_spent_cum_uusd=12, gamma_block=40, prev_gamma_revenue_cum_uusd=5,
    )
    h = pf.header
    assert (h.period, h.netuid, h.period_ms) == (P, NETUID, PERIOD_MS)
    assert (h.start_ms, h.end_ms) == period_bounds(P, PERIOD_MS)
    assert h.leaf_count == 3 and h.prev == ZERO_HASH
    assert [leaf_sort_key(lf) for lf in pf.leaves] == sorted(leaf_sort_key(lf) for lf in leaves)
    assert h.root == merkle_root_hex([dumps(lf) for lf in order_leaves(leaves)])
    assert h.available_root == available_root(AvailableEntry(lf.device_pub, PERIOD_MS - 7, 1) for lf in leaves)
    assert h.available_count == 3 and h.up_ms == PERIOD_MS - 7
    assert [(b.block, b.first_period, b.last_period) for b in h.buybacks] == [(3, P - 1, P - 1), (9, P - 3, P - 1)]
    assert h.revenue_uusd == revenue_by_rail(leaves)
    assert (h.gamma_spent_cum_uusd, h.gamma_block) == (12, 40)
    assert h.gamma_revenue_cum_uusd == 5 + h.revenue_uusd.get("gamma", 0)
    assert h.demand == {"pixel-8a": DemandStat(served_renters=1, unmet_renters=0)}
    assert h.demand_window == {"pixel-8a": DemandStat(served_renters=4, unmet_renters=2)}
    assert h.gateway_key == GATEWAY.ss58_address
    assert pf.header_hash == hash_canonical(h)
    assert sr25519.verify(GATEWAY.ss58_address, header_sig_preimage(pf.header_hash), pf.sig)

    verdict, check = verify_period_file(pf, GATEWAY.ss58_address, ZERO_HASH, expected_period=P,
                                        expected_period_ms=PERIOD_MS, expected_netuid=NETUID)
    assert verdict is PeriodVerdict.GOOD
    assert check.problems == () and check.revenue_matches_leaves


def test_ten_million_dollars_of_gamma_still_build(builder: PeriodBuilder) -> None:
    """Gamma spend is published in uusd: $10M (10^16 gamma units, above 2^53) is 10^13 uusd and the header builds."""
    pf = builder.build(P, [], ZERO_HASH, gamma_spent_cum_uusd=10**13, gamma_block=40,
                       prev_gamma_revenue_cum_uusd=9 * 10**12)
    assert verify_period_file(pf, GATEWAY.ss58_address, ZERO_HASH, expected_period=P)[0] is PeriodVerdict.GOOD
    assert pf.header.gamma_spent_cum_uusd == 10**13 and pf.header.gamma_revenue_cum_uusd == 9 * 10**12


@pytest.mark.parametrize("field", ["gamma_spent_cum_uusd", "gamma_block", "prev_gamma_revenue_cum_uusd"])
def test_integers_canonical_json_cannot_encode_fail_the_build(builder: PeriodBuilder, field: str) -> None:
    """A value above 2^53 - 1 is a PeriodBuildError (the ledger writer alerts on it), never an unhandled error."""
    with pytest.raises(PeriodBuildError):
        builder.build(P, [], ZERO_HASH, **{field: 2**53})  # type: ignore[arg-type]
    with pytest.raises(PeriodBuildError):
        builder.build(P, [], ZERO_HASH, buybacks=[BuybackRef.model_construct(
            kind="stake_burn", block=2**53, extrinsic_index=0, hotkey=MINER, amount_rao=1, first_period=0,
            last_period=0)])


def test_input_order_does_not_change_the_file(builder: PeriodBuilder) -> None:
    leaves = leaves_for_period(5)
    shuffled = leaves[:]
    random.Random(1).shuffle(shuffled)  # noqa: S311 - deterministic shuffle, not crypto
    a = builder.build(P, leaves, ZERO_HASH)
    b = builder.build(P, shuffled, ZERO_HASH)
    assert a.header_hash == b.header_hash and a.leaves == b.leaves


def test_empty_period_has_a_header(builder: PeriodBuilder) -> None:
    pf = builder.build(P, [], ZERO_HASH)
    assert pf.header.root == EMPTY_ROOT_HEX and pf.header.leaf_count == 0
    assert pf.header.available_root == EMPTY_ROOT_HEX
    assert verify_period_file(pf, GATEWAY.ss58_address)[0] is PeriodVerdict.GOOD


def test_headers_chain_by_prev(builder: PeriodBuilder) -> None:
    prev = ZERO_HASH
    for period in range(P, P + 3):
        pf = builder.build(period, leaves_for_period(2, period), prev)
        assert verify_period_file(pf, GATEWAY.ss58_address, prev)[0] is PeriodVerdict.GOOD
        prev = pf.header_hash
    assert verify_period_file(pf, GATEWAY.ss58_address, ZERO_HASH)[0] is PeriodVerdict.UNCHAINED


def test_explicit_revenue_and_adjustments(builder: PeriodBuilder) -> None:
    leaves = leaves_for_period(2)
    card = leaves[0].model_copy(update={"rail": Rail.CARD})
    adj = build_adjustment_leaf(card, period=P, adj_seq=1, amount_uusd=-10)
    pf = builder.build(P, [card, leaves[1], adj], ZERO_HASH)
    assert pf.leaves[pf.leaves.index(adj) - 1].lease_id == adj.lease_id  # adjustment right after its lease
    assert pf.header.revenue_uusd == {"card": card.amount_uusd - 10, "fake": leaves[1].amount_uusd}
    total = sum(lf.amount_uusd for lf in leaves)
    explicit = builder.build(P, leaves, ZERO_HASH, revenue_uusd={Rail.FAKE: total, Rail.CARD: 0})
    verdict, check = verify_period_file(explicit, GATEWAY.ss58_address)
    assert verdict is PeriodVerdict.GOOD and check.revenue_matches_leaves  # a zero rail equals a missing one
    with pytest.raises(PeriodBuildError, match="revenue_uusd"):
        builder.build(P, leaves, ZERO_HASH, revenue_uusd={Rail.CARD: 5})
    with pytest.raises(PeriodBuildError, match="revenue_uusd"):
        builder.build(P, leaves, ZERO_HASH, revenue_uusd={Rail.FAKE: total + 1})


def test_revenue_matches() -> None:
    leaves = leaves_for_period(2)
    total = sum(lf.amount_uusd for lf in leaves)
    assert revenue_matches({"fake": total}, leaves)
    assert revenue_matches({"fake": total, "card": 0}, leaves)
    assert not revenue_matches({"fake": total, "card": 1}, leaves)
    assert not revenue_matches({}, leaves) and revenue_matches({}, []) and revenue_matches({"gamma": 0}, [])


def test_demand_window_defaults_to_empty_and_is_signed(builder: PeriodBuilder) -> None:
    plain = builder.build(P, [], ZERO_HASH)
    assert plain.header.demand_window == {}
    windowed = builder.build(P, [], ZERO_HASH, demand_window={"pixel-8a": DemandStat(served_renters=3,
                                                                                         unmet_renters=1)})
    assert windowed.header_hash != plain.header_hash
    assert verify_period_file(windowed, GATEWAY.ss58_address)[0] is PeriodVerdict.GOOD
    edited = windowed.header.model_copy(update={"demand_window": {}})
    forged = windowed.model_copy(update={"header": edited})
    assert verify_period_file(forged, GATEWAY.ss58_address)[0] is PeriodVerdict.HASH_MISMATCH


def resign(pf: PeriodFile, **header_fields: object) -> PeriodFile:
    """``pf`` with header fields changed and validly re-signed by the gateway (a buggy or lying gateway)."""
    header = pf.header.model_copy(update=header_fields)
    header_hash = hash_canonical(header)
    return pf.model_copy(update={"header": header, "header_hash": header_hash,
                                 "sig": sr25519.sign(GATEWAY, header_sig_preimage(header_hash))})


def test_signed_revenue_mismatch_is_bad_header(builder: PeriodBuilder) -> None:
    pf = builder.build(P, leaves_for_period(2), ZERO_HASH)
    for revenue in ({"fake": pf.header.revenue_uusd["fake"] + 1}, {}, {**pf.header.revenue_uusd, "card": 7}):
        verdict, check = verify_period_file(resign(pf, revenue_uusd=revenue), GATEWAY.ss58_address)
        assert verdict is PeriodVerdict.BAD_HEADER, revenue
        assert not check.header_ok and not check.revenue_matches_leaves and check.root_ok and check.leaves_ok


def test_signed_leaf_count_mismatch_is_bad_header(builder: PeriodBuilder) -> None:
    pf = builder.build(P, leaves_for_period(2), ZERO_HASH)
    verdict, check = verify_period_file(resign(pf, leaf_count=3), GATEWAY.ss58_address)
    assert verdict is PeriodVerdict.BAD_HEADER and not check.header_ok and check.root_ok


def test_builder_refuses_bad_leaves(builder: PeriodBuilder) -> None:
    leaves = leaves_for_period(2)
    with pytest.raises(PeriodBuildError, match="belongs to period"):
        builder.build(P + 1, leaves, ZERO_HASH)
    with pytest.raises(PeriodBuildError, match="duplicate"):
        builder.build(P, [leaves[0], leaves[0]], ZERO_HASH)
    with pytest.raises(PeriodBuildError):
        builder.build(P, leaves, "not-a-hash")
    with pytest.raises(PeriodBuildError):
        PeriodBuilder(netuid=NETUID, period_ms=0, signer=GATEWAY)


@pytest.mark.parametrize("rail", [Rail.GAMMA, Rail.FAKE])
def test_adjustments_exist_only_on_the_card_rail(builder: PeriodBuilder, rail: Rail) -> None:
    """ECO2-1 (lead decision M): only card payments are refunded. An adjustment on another rail would let gamma revenue
    go negative and the cumulative gamma count claim the same spend again, so the gateway refuses to build it and
    validators find it BAD_LEAF."""
    lease = leaves_for_period(1)[0].model_copy(update={"rail": rail})
    refund = build_adjustment_leaf(lease, period=P, adj_seq=1, amount_uusd=-lease.amount_uusd)
    with pytest.raises(PeriodBuildError, match=f"adjustment .* on rail {rail.value}"):
        builder.build(P, [lease, refund], ZERO_HASH)
    clean = builder.build(P, [lease], ZERO_HASH)  # signed in by a gateway that skips the check
    forged = resign(clean.model_copy(update={"leaves": order_leaves([lease, refund])}), leaf_count=2,
                    root=leaves_root([lease, refund]), revenue_uusd=revenue_by_rail([lease, refund]))
    verdict, check = verify_period_file(forged, GATEWAY.ss58_address)
    assert verdict is PeriodVerdict.BAD_LEAF and check.root_ok and not check.leaves_ok
    assert any("only card payments are refunded" in problem for problem in check.problems)


def test_builder_refuses_lease_leaf_ending_in_another_period() -> None:
    wide = PeriodBuilder(netuid=NETUID, period_ms=PERIOD_MS * 2, signer=GATEWAY)
    leaf = leaves_for_period(1)[0]  # leaf.period is based on PERIOD_MS
    with pytest.raises(PeriodBuildError, match="ends outside"):
        wide.build(leaf.period, [leaf], ZERO_HASH)


def test_public_only_signer_is_refused() -> None:
    public = Keypair(ss58_address=GATEWAY.ss58_address)
    with pytest.raises(PeriodBuildError):
        PeriodBuilder(netuid=NETUID, period_ms=PERIOD_MS, signer=public).build(P, [], ZERO_HASH)


# ---- verification failures -----------------------------------------------------------------------


@pytest.fixture
def good(builder: PeriodBuilder) -> PeriodFile:
    return builder.build(P, leaves_for_period(3), ZERO_HASH)


def test_wrong_gateway_key(good: PeriodFile) -> None:
    verdict, check = verify_period_file(good, OTHER.ss58_address)
    assert verdict is PeriodVerdict.BAD_SIG and not check.sig_ok


def test_bad_signature(good: PeriodFile) -> None:
    forged = good.model_copy(update={"sig": sr25519.sign(OTHER, header_sig_preimage(good.header_hash))})
    assert verify_period_file(forged, GATEWAY.ss58_address)[0] is PeriodVerdict.BAD_SIG


def test_header_edited_after_signing(good: PeriodFile) -> None:
    edited = good.model_copy(update={"header": good.header.model_copy(update={"gamma_spent_cum_uusd": 99})})
    verdict, check = verify_period_file(edited, GATEWAY.ss58_address)
    assert verdict is PeriodVerdict.HASH_MISMATCH and check.sig_ok and not check.hash_ok


def test_tampered_leaf(good: PeriodFile) -> None:
    leaves = list(good.leaves)
    leaves[1] = leaves[1].model_copy(update={"demand_class": "pixel-9"})
    verdict, check = verify_period_file(good.model_copy(update={"leaves": leaves}), GATEWAY.ss58_address)
    assert verdict is PeriodVerdict.BAD_LEAF and not check.root_ok


def test_dropped_leaf(good: PeriodFile) -> None:
    verdict, check = verify_period_file(good.model_copy(update={"leaves": good.leaves[:-1]}), GATEWAY.ss58_address)
    # The served leaves are not the signed ones, so count and revenue mismatches are reported as BAD_LEAF.
    assert verdict is PeriodVerdict.BAD_LEAF and not check.header_ok and not check.root_ok
    assert not check.revenue_matches_leaves


def test_misordered_leaves(good: PeriodFile) -> None:
    swapped = [good.leaves[1], good.leaves[0], *good.leaves[2:]]
    verdict, check = verify_period_file(good.model_copy(update={"leaves": swapped}), GATEWAY.ss58_address)
    assert verdict is PeriodVerdict.BAD_LEAF and not check.order_ok and check.root_ok


def test_leaf_of_another_period_signed_in(builder: PeriodBuilder) -> None:
    pf = builder.build(P, leaves_for_period(1), ZERO_HASH)
    stray = leaves_for_period(1, P + 1)[0]
    header = pf.header.model_copy(update={"leaf_count": 2, "root": leaves_root([*pf.leaves, stray])})
    header_hash = hash_canonical(header)
    forged = PeriodFile(header=header, header_hash=header_hash, leaves=order_leaves([*pf.leaves, stray]),
                        sig=sr25519.sign(GATEWAY, header_sig_preimage(header_hash)))
    verdict, check = verify_period_file(forged, GATEWAY.ss58_address)
    assert verdict is PeriodVerdict.BAD_LEAF and check.root_ok and not check.leaves_ok


def test_expected_header_fields(good: PeriodFile) -> None:
    key = GATEWAY.ss58_address
    assert verify_period_file(good, key, expected_period=P + 1)[0] is PeriodVerdict.BAD_HEADER
    assert verify_period_file(good, key, expected_period_ms=PERIOD_MS + 1)[0] is PeriodVerdict.BAD_HEADER
    assert verify_period_file(good, key, expected_netuid=NETUID + 1)[0] is PeriodVerdict.BAD_HEADER
    # A wrong header field outranks a leaf problem.
    tampered = good.model_copy(update={"leaves": good.leaves[:-1]})
    assert verify_period_file(tampered, key, expected_netuid=NETUID + 1)[0] is PeriodVerdict.BAD_HEADER


@pytest.mark.parametrize("change", [{"start_ms": P * PERIOD_MS + 1}, {"up_ms": PERIOD_MS + 1}])
def test_header_bounds_must_match_period(builder: PeriodBuilder, change: dict[str, int]) -> None:
    pf = builder.build(P, [], ZERO_HASH)
    header = pf.header.model_copy(update=change)
    header_hash = hash_canonical(header)
    forged = PeriodFile(header=header, header_hash=header_hash, leaves=[],
                        sig=sr25519.sign(GATEWAY, header_sig_preimage(header_hash)))
    verdict, check = verify_period_file(forged, GATEWAY.ss58_address)
    assert verdict is PeriodVerdict.BAD_HEADER and not check.header_ok


@pytest.mark.parametrize(("entries", "up_ms", "problem"), [
    ([AvailableEntry("ab" * 32, 11)], 10, "admitted longer than the gateway ran"),
    ([AvailableEntry("ab" * 32, 5), AvailableEntry("ab" * 32, 6)], 10, "two entries"),
    ([AvailableEntry("ab" * 32, 5, leases=1, failures=2)], 10, "more failures than leases"),
    ([AvailableEntry("ab" * 32, 0)], 10, "empty entry"),
    ([AvailableEntry("AB" * 32, 5)], 10, "malformed entry"),
    ([], PERIOD_MS + 1, "up_ms exceeds period_ms"),
])
def test_builder_refuses_a_bad_available_set(builder: PeriodBuilder, entries: list[AvailableEntry], up_ms: int,
                                             problem: str) -> None:
    with pytest.raises(PeriodBuildError, match=problem):
        builder.build(P, [], ZERO_HASH, available=entries, up_ms=up_ms)


def test_available_entries_parse_strictly() -> None:
    entry = AvailableEntry("ab" * 32, 3_600_000, 4, 1)
    assert entry.entry == "ab" * 32 + "|3600000|4|1" and AvailableEntry.parse(entry.entry) == entry
    for bad in ("ab" * 32 + "|01|0|0", "ab" * 32 + "|1|0|0\n", "AB" * 32 + "|1|0|0", "ab" * 32 + "|-1|0|0",
                "ab" * 32 + "|1|0", "ab" * 31 + "|1|0|0", "ab" * 32 + "|1|0|0|0"):
        with pytest.raises(ValueError):
            AvailableEntry.parse(bad)
