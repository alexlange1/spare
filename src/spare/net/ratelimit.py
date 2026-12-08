"""In-process per-key token buckets, shared by the gateway (sign-ups, top-ups, gamma links, view tickets, actions,
relayed nonces) and the miner host (nonce signatures per validator and phone), and the key of a client address for
per-address limits."""

from __future__ import annotations

import ipaddress
import time
from collections import OrderedDict
from collections.abc import Callable

MAX_KEYS = 100_000
IPV6_PREFIX = 64  # one subscriber usually holds a whole /64


class TokenBucket:
    """A per-key token bucket (in-process). ``allow(key)`` takes one token if available.

    Keys are kept in least recently used order. A bucket that has refilled is the same as a key never seen, so the
    least recently used keys are dropped once they are full again (each call drops those at the old end, which is
    amortised O(1)), and beyond ``max_keys`` the least recently used key is dropped even if it is not full yet.
    """

    def __init__(self, rate_per_s: float, burst: int, *, max_keys: int = MAX_KEYS,
                 monotonic: Callable[[], float] = time.monotonic) -> None:
        if rate_per_s <= 0 or burst < 1 or max_keys < 1:
            raise ValueError("rate must be > 0, burst >= 1 and max_keys >= 1")
        self._rate = rate_per_s
        self._burst = float(burst)
        self._max_keys = max_keys
        self._monotonic = monotonic
        self._state: OrderedDict[str, tuple[float, float]] = OrderedDict()  # key -> (tokens, last use)

    def __len__(self) -> int:
        return len(self._state)

    def allow(self, key: str) -> bool:
        now = self._monotonic()
        tokens, last = self._state.pop(key, (self._burst, now))
        tokens = min(self._burst, tokens + (now - last) * self._rate)
        allowed = tokens >= 1.0
        self._state[key] = (tokens - 1.0 if allowed else tokens, now)  # now the most recently used key
        self._prune(now)
        return allowed

    def _prune(self, now: float) -> None:
        state = self._state
        while state:  # stops at the key just used at the latest: its bucket is never full
            tokens, last = next(iter(state.values()))
            if len(state) <= self._max_keys and tokens + (now - last) * self._rate < self._burst:
                return
            state.popitem(last=False)


def address_key(host: str | None) -> str:
    """The rate-limit key of a client address: an IPv4 address itself (also when IPv4-mapped), an IPv6 address by
    its /64, so that rotating addresses inside one subscriber's prefix does not reset its limit. Anything else (no
    address, a unix socket) is kept as it is."""
    if not host:
        return "unknown"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ipaddress.IPv6Network((address, IPV6_PREFIX), strict=False))
    return str(address)
