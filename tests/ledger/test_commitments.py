"""Commitment tracking: every PeriodVerdict rule of spare.protocol.ledger, chain walks and forks."""

from __future__ import annotations

import random
from collections.abc import Sequence

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from spare.crypto.canonical import hash_canonical
from spare.crypto.merkle import EMPTY_ROOT_HEX
from spare.ledger import CommitmentTracker, LedgerError
from spare.ledger.commitments import ObservedCommitment
from spare.protocol.common import ZERO_HASH
from spare.protocol.ledger import PeriodHeader, commitment_payload
from spare.protocol.status import PeriodVerdict

PERIOD_MS = 1_000
DEADLINE_MS = 300
GATEWAY_KEY = "5DPkoCC9u8i6NpPzNqUzCsUMoiYt64fRuqGeaEkHKfr16SqA"


def header(period: int, prev: str, salt: int = 0) -> PeriodHeader:
    return PeriodHeader(
        netuid=2, period=period, period_ms=PERIOD_MS, start_ms=period * PERIOD_MS, end_ms=(period + 1) * PERIOD_MS,
        leaf_count=0, root=EMPTY_ROOT_HEX, prev=prev, up_ms=PERIOD_MS, available_root=EMPTY_ROOT_HEX,
        available_count=0,
        gamma_spent_cum_uusd=salt, gateway_key=GATEWAY_KEY,
    )


def chain(first: int, n: int) -> list[PeriodHeader]:
    out: list[PeriodHeader] = []
    prev = ZERO_HASH
    for p in range(first, first + n):
        out.append(header(p, prev))
        prev = hash_canonical(out[-1])
    return out


def end(period: int) -> int:
    return (period + 1) * PERIOD_MS


def tracker(headers: Sequence[PeriodHeader] = (), first_period: int | None = None) -> CommitmentTracker:
    t = CommitmentTracker(period_ms=PERIOD_MS, commit_deadline_ms=DEADLINE_MS, first_period=first_period)
    for h in headers:
        t.add_header(h)
    return t


def commit(t: CommitmentTracker, h: PeriodHeader, ts: int, block: int | None = None) -> None:
    t.observe(ts // 10 if block is None else block, ts, commitment_payload(h.period, hash_canonical(h)))


def test_good_on_time_and_exactly_at_deadline() -> None:
    hs = chain(10, 2)
    t = tracker(hs, first_period=10)
    commit(t, hs[0], end(10) + 100)
    commit(t, hs[1], end(11) + DEADLINE_MS)
    assert t.verdicts([10, 11]) == {10: PeriodVerdict.GOOD, 11: PeriodVerdict.GOOD}


def test_late_commit_uses_chain_time() -> None:
    hs = chain(10, 1)
    t = tracker(hs)
    commit(t, hs[0], end(10) + DEADLINE_MS + 1)
    assert t.verdict(10) is PeriodVerdict.LATE_COMMIT
    assert t.deadline_ms(10) == end(10) + DEADLINE_MS


def test_earliest_commitment_counts() -> None:
    hs = chain(10, 1)
    t = tracker(hs)
    commit(t, hs[0], end(10) + 5_000)
    commit(t, hs[0], end(10) + 10)  # observed later, landed earlier
    assert t.verdict(10) is PeriodVerdict.GOOD


def test_missing_commit() -> None:
    hs = chain(10, 2)
    t = tracker(hs)
    commit(t, hs[0], end(10))
    assert t.verdict(11) is PeriodVerdict.MISSING_COMMIT
    assert t.verdict(12) is PeriodVerdict.MISSING_COMMIT


def test_later_commitment_covers_earlier_periods_through_prev() -> None:
    hs = chain(10, 3)
    t = CommitmentTracker(period_ms=PERIOD_MS, commit_deadline_ms=5_000)
    for h in hs:
        t.add_header(h)
    commit(t, hs[2], end(12) + 10)
    assert t.verdicts([10, 11, 12]) == {10: PeriodVerdict.GOOD, 11: PeriodVerdict.GOOD, 12: PeriodVerdict.GOOD}
    assert t.attested_hash(10) == hash_canonical(hs[0])


def test_covering_commitment_still_has_to_meet_each_deadline() -> None:
    hs = chain(10, 3)
    t = tracker(hs)
    commit(t, hs[2], end(12) + 10)
    assert t.verdicts([10, 11, 12]) == {
        10: PeriodVerdict.LATE_COMMIT,
        11: PeriodVerdict.LATE_COMMIT,
        12: PeriodVerdict.GOOD,
    }


def test_unchained_when_the_walk_cannot_reach_the_period() -> None:
    hs = chain(10, 3)
    t = tracker([hs[0], hs[2]])  # header of 11 unknown
    commit(t, hs[2], end(12))
    assert t.verdict(12) is PeriodVerdict.GOOD
    assert t.verdict(11) is PeriodVerdict.FILE_UNAVAILABLE
    assert t.verdict(10) is PeriodVerdict.UNCHAINED


def test_file_unavailable_when_committed_but_unserved() -> None:
    hs = chain(10, 1)
    t = tracker()
    commit(t, hs[0], end(10))
    assert t.verdict(10) is PeriodVerdict.FILE_UNAVAILABLE


def test_hash_mismatch_when_served_header_differs() -> None:
    committed = header(10, ZERO_HASH)
    served = header(10, ZERO_HASH, salt=1)
    t = tracker([served])
    commit(t, committed, end(10))
    assert t.verdict(10) is PeriodVerdict.HASH_MISMATCH
    assert not t.gateway_fraud


def test_two_commitments_for_one_period_are_a_fork() -> None:
    a, b = header(10, ZERO_HASH), header(10, ZERO_HASH, salt=1)
    t = tracker([a])
    commit(t, a, end(10))
    commit(t, b, end(10) + 1)
    assert t.verdict(10) is PeriodVerdict.FORKED
    assert t.forked_periods() == [10] and t.gateway_fraud
    assert t.attested_hash(10) is None


def test_two_signed_headers_for_one_period_are_a_fork() -> None:
    t = tracker([header(10, ZERO_HASH), header(10, ZERO_HASH, salt=1)])
    assert t.verdict(10) is PeriodVerdict.FORKED and t.gateway_fraud


def test_rewritten_history_through_prev_is_a_fork() -> None:
    hs = chain(10, 2)
    rewritten = header(10, ZERO_HASH, salt=7)
    next_on_rewrite = header(11, hash_canonical(rewritten))
    t = tracker([hs[0], next_on_rewrite])
    commit(t, hs[0], end(10))
    commit(t, next_on_rewrite, end(11))
    assert t.verdict(10) is PeriodVerdict.FORKED
    assert t.verdict(11) is PeriodVerdict.UNCHAINED  # its prev is not the served header of 10
    assert t.gateway_fraud


def test_genesis_rules_with_first_period() -> None:
    hs = chain(10, 2)
    detached = header(11, ZERO_HASH)  # claims to be a fresh start after period 10
    t = tracker([hs[0], detached], first_period=10)
    commit(t, hs[0], end(10))
    commit(t, detached, end(11))
    assert t.verdict(10) is PeriodVerdict.GOOD
    assert t.verdict(11) is PeriodVerdict.UNCHAINED

    not_genesis = header(10, "ab" * 32)
    t2 = tracker([not_genesis], first_period=10)
    commit(t2, not_genesis, end(10))
    assert t2.verdict(10) is PeriodVerdict.UNCHAINED


def test_observe_ignores_foreign_payloads_and_duplicates() -> None:
    t = tracker()
    assert t.observe(1, 1, "hello") is None
    assert t.observe(1, 1, "sd1|1|2|" + "00" * 32) is None
    hs = chain(10, 1)
    payload = commitment_payload(10, hash_canonical(hs[0]))
    first = t.observe(5, 50, payload)
    assert first == ObservedCommitment(10, hash_canonical(hs[0]), 5, 50)
    assert t.observe(5, 50, payload) == first
    assert t.latest_commitment() == first


def test_latest_commitment_prefers_highest_period() -> None:
    hs = chain(10, 2)
    t = tracker(hs)
    assert t.latest_commitment() is None
    commit(t, hs[1], 9_000)
    commit(t, hs[0], 20_000)
    commit(t, hs[1], 8_000)
    latest = t.latest_commitment()
    assert latest is not None and (latest.period, latest.block_timestamp_ms) == (11, 8_000)


def test_header_with_other_period_length_is_refused() -> None:
    t = CommitmentTracker(period_ms=PERIOD_MS * 2, commit_deadline_ms=DEADLINE_MS)
    with pytest.raises(LedgerError):
        t.add_header(header(10, ZERO_HASH))
    with pytest.raises(LedgerError):
        CommitmentTracker(period_ms=0, commit_deadline_ms=1)


def test_claims_report_earliest_timestamp_per_hash() -> None:
    hs = chain(10, 2)
    t = tracker(hs)
    commit(t, hs[1], 50_000)
    commit(t, hs[0], 40_000)
    assert t.claims(10) == {hash_canonical(hs[0]): 40_000}
    assert t.claims(11) == {hash_canonical(hs[1]): 50_000}
    assert t.claims(12) == {}


@settings(max_examples=60, deadline=None)
@given(
    n=st.integers(min_value=1, max_value=12),
    committed=st.lists(st.tuples(st.integers(min_value=0, max_value=11), st.integers(min_value=0, max_value=900)),
                       min_size=1, max_size=12),
    seed=st.integers(min_value=0, max_value=2**32),
)
def test_property_honest_gateway_never_looks_fraudulent(
    n: int, committed: list[tuple[int, int]], seed: int
) -> None:
    hs = chain(100, n)
    events = [(hs[i % n], end(100 + i % n) + delay) for i, delay in committed]
    verdicts = []
    for order_seed in (seed, seed + 1):
        rnd = random.Random(order_seed)  # noqa: S311 - deterministic shuffle, not crypto
        shuffled_headers = hs[:]
        rnd.shuffle(shuffled_headers)
        shuffled_events = events[:]
        rnd.shuffle(shuffled_events)
        t = tracker(shuffled_headers, first_period=100)
        for h, ts in shuffled_events:
            commit(t, h, ts)
        assert not t.gateway_fraud
        verdicts.append(t.verdicts(range(100, 100 + n)))
    assert verdicts[0] == verdicts[1]  # observation order never matters

    top = max(h.period for h, _ in events)
    for period, verdict in verdicts[0].items():
        if period > top:
            assert verdict is PeriodVerdict.MISSING_COMMIT
        else:
            assert verdict in (PeriodVerdict.GOOD, PeriodVerdict.LATE_COMMIT)
            direct = [ts for h, ts in events if h.period == period]
            if direct and min(direct) <= end(period) + DEADLINE_MS:
                assert verdict is PeriodVerdict.GOOD
