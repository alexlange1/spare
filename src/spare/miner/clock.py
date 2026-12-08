"""The host's estimate of the gateway clock (docs/ARCHITECTURE.md §4).

Lease expiry (``LeaseStart.expires_ms``) is on the gateway clock. The host estimates ``offset = gateway - host``
from round trips: each sample is ``gateway_t + rtt/2 - host_receive_t``, and the estimate is the median of the
last five samples, so one delayed message does not move it.
"""

from __future__ import annotations

import statistics
import threading
import time
from collections import deque
from collections.abc import Callable

SAMPLES = 5


def wall_ms() -> int:
    """Host wall clock in ms."""
    return time.time_ns() // 1_000_000


class GatewayClock:
    """Median-of-5 offset estimate of the gateway clock. Thread-safe; starts at offset 0."""

    def __init__(self, *, now_ms: Callable[[], int] = wall_ms, samples: int = SAMPLES) -> None:
        if samples < 1:
            raise ValueError("samples must be >= 1")
        self._now_ms = now_ms
        self._samples: deque[int] = deque(maxlen=samples)
        self._lock = threading.Lock()

    def host_ms(self) -> int:
        return self._now_ms()

    def observe(self, gateway_t_ms: int, rtt_ms: float, received_host_ms: int | None = None) -> int:
        """Add a sample from a gateway timestamp seen ``rtt_ms`` round trip after it left; returns the estimate."""
        received = self._now_ms() if received_host_ms is None else received_host_ms
        sample = round(gateway_t_ms + max(0.0, rtt_ms) / 2 - received)
        with self._lock:
            self._samples.append(sample)
            return self._estimate()

    def _estimate(self) -> int:
        return round(statistics.median(self._samples)) if self._samples else 0

    @property
    def offset_ms(self) -> int:
        """Current estimate of ``gateway clock - host clock`` (0 before any sample)."""
        with self._lock:
            return self._estimate()

    @property
    def sample_count(self) -> int:
        with self._lock:
            return len(self._samples)

    def gateway_ms(self) -> int:
        """Estimated gateway clock now."""
        return self._now_ms() + self.offset_ms
