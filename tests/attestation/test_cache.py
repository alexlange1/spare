"""IdentityCache: a miss is verified once however many ask, one hotkey verifies one uncached chain at a time, on the
attestation verifier's own threads, and a caller that goes away leaves the verification to the others."""

from __future__ import annotations

import asyncio
import threading
import time

import pytest

from spare.attestation import cache as cache_module
from spare.attestation.bundle import IdentityVerdict, VerifierConfig
from spare.attestation.cache import IdentityCache

from .helpers import HOTKEY, OTHER_HOTKEY


class SlowVerifier:
    """Stands in for verify_identity_chain: records calls, threads and the concurrency per hotkey."""

    def __init__(self, real: object, delay_s: float = 0.02) -> None:
        self._real = real
        self._delay_s = delay_s
        self._lock = threading.Lock()
        self.calls: list[tuple[bytes, str]] = []
        self.threads: set[str] = set()
        self.running: dict[str, int] = {}
        self.most: dict[str, int] = {}

    def __call__(self, chain_der: list[bytes], *, miner_hotkey: str, config: VerifierConfig) -> IdentityVerdict:
        with self._lock:
            self.calls.append((chain_der[0], miner_hotkey))
            self.threads.add(threading.current_thread().name)
            self.running[miner_hotkey] = self.running.get(miner_hotkey, 0) + 1
            self.most[miner_hotkey] = max(self.most.get(miner_hotkey, 0), self.running[miner_hotkey])
        time.sleep(self._delay_s)
        with self._lock:
            self.running[miner_hotkey] -= 1
        return self._real(chain_der, miner_hotkey=miner_hotkey, config=config)  # type: ignore[operator]


@pytest.fixture
def slow(monkeypatch: pytest.MonkeyPatch) -> SlowVerifier:
    verifier = SlowVerifier(cache_module.verify_identity_chain)
    monkeypatch.setattr(cache_module, "verify_identity_chain", verifier)
    return verifier


def _chain(i: int) -> list[bytes]:
    return [b"junk leaf %d" % i, b"junk root"]


async def test_concurrent_misses_are_verified_once(slow: SlowVerifier, config: VerifierConfig) -> None:
    cache = IdentityCache()
    verdicts = await asyncio.gather(*(cache.verdict(_chain(1), miner_hotkey=HOTKEY, config=config) for _ in range(8)))
    assert len(slow.calls) == 1 and all(v is verdicts[0] for v in verdicts)
    assert await cache.verdict(_chain(1), miner_hotkey=HOTKEY, config=config) is verdicts[0]
    assert len(slow.calls) == 1 and len(cache) == 1
    assert slow.threads and all(name.startswith("spare-attest") for name in slow.threads)


async def test_one_hotkey_verifies_one_uncached_chain_at_a_time(slow: SlowVerifier, config: VerifierConfig) -> None:
    """INC-DT-8: every socket of a hotkey verified its own announcements at once, sharing one executor."""
    cache = IdentityCache()
    await asyncio.gather(*(cache.verdict(_chain(i), miner_hotkey=HOTKEY, config=config) for i in range(6)),
                         *(cache.verdict(_chain(i), miner_hotkey=OTHER_HOTKEY, config=config) for i in range(6)))
    assert len(slow.calls) == 12
    assert slow.most == {HOTKEY: 1, OTHER_HOTKEY: 1}
    assert cache._turns == {} and cache._pending == {}  # noqa: SLF001 - nothing is kept for idle hotkeys


async def test_a_cancelled_caller_leaves_the_verification_to_the_others(slow: SlowVerifier,
                                                                       config: VerifierConfig) -> None:
    cache = IdentityCache()
    first = asyncio.create_task(cache.verdict(_chain(1), miner_hotkey=HOTKEY, config=config))
    second = asyncio.create_task(cache.verdict(_chain(1), miner_hotkey=HOTKEY, config=config))
    await asyncio.sleep(0)
    first.cancel()
    verdict = await second
    assert first.cancelled() and not verdict.ok and len(slow.calls) == 1
