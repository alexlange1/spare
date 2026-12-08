"""spare.net.ratelimit: token buckets stay bounded and cheap however many keys pass, and IPv6 clients are keyed by
their /64."""

from __future__ import annotations

import time

import pytest

from spare.net.ratelimit import TokenBucket, address_key


class Clock:
    def __init__(self) -> None:
        self.now = 1_000.0

    def __call__(self) -> float:
        return self.now


def test_tokens_refill_at_the_rate() -> None:
    clock = Clock()
    bucket = TokenBucket(rate_per_s=0.5, burst=2, monotonic=clock)
    assert bucket.allow("a") and bucket.allow("a") and not bucket.allow("a")
    assert bucket.allow("b")  # every key has its own bucket
    clock.now += 1.9
    assert not bucket.allow("a")  # 0.95 tokens
    clock.now += 0.2
    assert bucket.allow("a") and not bucket.allow("a")
    with pytest.raises(ValueError):
        TokenBucket(rate_per_s=1, burst=1, max_keys=0)


def test_keys_whose_buckets_refilled_are_dropped() -> None:
    """SEC-10 / ROB-15: 100,001 keys, then an idle time of burst / rate: the next call drops them all (a full bucket
    is the same as a new key) instead of keeping every key and rebuilding the map on each call."""
    clock = Clock()
    bucket = TokenBucket(rate_per_s=0.5, burst=20, monotonic=clock)
    for n in range(100_001):
        assert bucket.allow(f"10.{n >> 16}.{(n >> 8) & 255}.{n & 255}")
    assert len(bucket) == 100_000  # the hard cap: the least recently used key went first
    clock.now += 20 / 0.5
    assert bucket.allow("new")
    assert len(bucket) == 1
    started = time.perf_counter()
    for n in range(1_000):
        bucket.allow(f"later-{n}")
    assert time.perf_counter() - started < 0.5  # no full rebuild per call (that took ~3 ms each)


def test_the_hard_cap_evicts_the_least_recently_used_key() -> None:
    clock = Clock()
    bucket = TokenBucket(rate_per_s=0.001, burst=2, max_keys=3, monotonic=clock)
    for key in ("a", "b", "c"):
        assert bucket.allow(key)
    assert bucket.allow("a") and not bucket.allow("a")  # "a" is drained and now the most recently used
    assert bucket.allow("d")  # four keys: "b" (least recently used) goes
    assert len(bucket) == 3 and not bucket.allow("a")  # "a" kept its state
    assert bucket.allow("b") and bucket.allow("b")  # "b" starts over with a full bucket


def test_ipv6_clients_are_keyed_by_their_64() -> None:
    assert address_key("2001:db8:1:2::1") == address_key("2001:db8:1:2:ffff:ffff:ffff:ffff") == "2001:db8:1:2::/64"
    assert address_key("2001:db8:1:3::1") != address_key("2001:db8:1:2::1")
    assert address_key("203.0.113.7") == "203.0.113.7" != address_key("203.0.113.8")
    assert address_key("::ffff:203.0.113.7") == "203.0.113.7"  # IPv4-mapped
    assert address_key(None) == "unknown" and address_key("testclient") == "testclient"
