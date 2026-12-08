"""An in-process per-key token bucket, shared by the gateway (sign-ups, actions, relayed nonces) and the miner host
(nonce signatures per validator and phone)."""

from __future__ import annotations

import time
from collections.abc import Callable


class TokenBucket:
    """A per-key token bucket (in-process). ``allow(key)`` takes one token if available."""

    def __init__(self, rate_per_s: float, burst: int, *, monotonic: Callable[[], float] = time.monotonic) -> None:
        if rate_per_s <= 0 or burst < 1:
            raise ValueError("rate must be > 0 and burst >= 1")
        self._rate = rate_per_s
        self._burst = float(burst)
        self._monotonic = monotonic
        self._state: dict[str, tuple[float, float]] = {}

    def allow(self, key: str) -> bool:
        now = self._monotonic()
        tokens, last = self._state.get(key, (self._burst, now))
        tokens = min(self._burst, tokens + (now - last) * self._rate)
        if tokens < 1.0:
            self._state[key] = (tokens, now)
            return False
        self._state[key] = (tokens - 1.0, now)
        if len(self._state) > 100_000:  # bound memory: forget the fullest buckets
            self._state = {k: v for k, v in self._state.items() if v[0] < self._burst}
        return True
