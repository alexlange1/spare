"""Unit tests: the SQLite store, the gateway clock, backoff, URL helpers and the session manager edge cases."""

from __future__ import annotations

import asyncio
import random
import sqlite3
import time
from pathlib import Path

import aiosqlite
import httpx
import pytest

from spare.miner.asgi import split_listen
from spare.miner.clock import GatewayClock
from spare.miner.fleet import Fleet
from spare.miner.hub_client import fetch_gateway_hotkey, hub_url
from spare.miner.link import Backoff, LinkError, TaskSet, first_completed
from spare.miner.sessions import ACTION_DONE_MAX_BYTES, SessionManager, _fit_for_hub
from spare.miner.store import LeaseRow, LeaseState, MinerStore, OutboxKind, StoreError
from spare.protocol.common import new_lease_id, new_nonce_hex
from spare.protocol.hub import ActionCommand, ActionDone, LeaseFailed, LeaseStart
from spare.protocol.leases import (
    ActionError,
    ActionResult,
    ActionType,
    EndReason,
    ListElementsAction,
    UiElement,
)
from spare.protocol.trust import TrustInfo, trust_message

from .helpers import GATEWAY, HOST_INFO, MINER, VALIDATOR_A, sim_phones


def row(lease_id: str, **kw: object) -> LeaseRow:
    values: dict[str, object] = {"lease_id": lease_id, "device_pub": "ab" * 32, "gateway_nonce": "cd" * 32,
                                 "expires_ms": 10, "boot_id": "b", "state": LeaseState.OPEN, "last_seq": 0,
                                 "served_ms": 0, "end_reason": None, "started_ms": 1, "last_t_ms": 5}
    values.update(kw)
    return LeaseRow(**values)  # type: ignore[arg-type]


async def test_store_lifecycle_is_idempotent(tmp_path: Path) -> None:
    path = tmp_path / "state" / "miner.sqlite3"
    lid = new_lease_id()
    async with MinerStore(path) as store:
        await store.start_lease(row(lid), '{"ready":1}')
        await store.start_lease(row(lid, served_ms=99), '{"ready":2}')  # replay: no change
        await store.record_receipt(lid, 1, 100, 1_005, '{"r":1}')
        await store.record_receipt(lid, 1, 100, 1_005, '{"r":1}')
        await store.record_receipt(lid, 2, 200, 2_005, '{"r":2}')
        await store.record_receipt(lid, 1, 100, 1_005, '{"r":1}')  # a late replay never moves a lease back
        pending = await store.pending()
        assert [(e.kind, e.seq) for e in pending] == [(OutboxKind.LEASE_READY, 0), (OutboxKind.RECEIPT, 1),
                                                      (OutboxKind.RECEIPT, 2)]
        assert pending[0].payload == '{"ready":1}'
        lease = await store.lease(lid)
        assert lease is not None
        assert (lease.last_seq, lease.served_ms, lease.last_t_ms, lease.state) == (2, 200, 2_005, LeaseState.OPEN)
        assert await store.ack([pending[0].id, pending[1].id]) == []
        await store.end_lease(lid, "released", 3, 300, '{"end":1}')
        assert (await store.lease(lid)).state is LeaseState.ENDED  # type: ignore[union-attr]
        await store.set_expiry(lid, 77)
    async with MinerStore(path) as store:  # survives a restart
        rest = await store.pending()
        assert [e.kind for e in rest] == [OutboxKind.RECEIPT, OutboxKind.LEASE_ENDED]
        assert [e.id for e in await store.pending(after_id=rest[0].id)] == [rest[1].id]
        assert await store.ack([e.id for e in rest]) == [lid]
        assert await store.leases() == [] and await store.outbox_size() == 0
        await store.record_commit(5, "sd1|5|1|" + "00" * 32, 100)
        await store.record_commit(5, "sd1|5|1|" + "00" * 32, 101)
        assert await store.commit_for(5) == ("sd1|5|1|" + "00" * 32, 101)
        assert await store.commit_for(6) is None


async def test_store_drop_and_forget(tmp_path: Path) -> None:
    async with MinerStore(tmp_path / "s.sqlite3") as store:
        a, b = new_lease_id(), new_lease_id()
        await store.start_lease(row(a), "{}")
        await store.start_lease(row(b, started_ms=2), "{}")
        await store.end_lease(b, "expired", 0, 0, "{}")
        assert [r.lease_id for r in await store.leases(LeaseState.OPEN)] == [a]
        await store.drop_outbox([a, b])
        assert [r.lease_id for r in await store.leases()] == [a]  # open leases are kept, ended ones go
        await store.forget_lease(a)
        assert await store.leases() == [] and await store.outbox_size() == 0
        await store.drop_outbox([])
        assert await store.ack([]) == []


async def test_store_pins_a_phones_first_identity(tmp_path: Path) -> None:
    """INC-DT-9: the first pinned identity stays until the operator forgets it; it survives a restart."""
    path = tmp_path / "s.sqlite3"
    async with MinerStore(path) as store:
        assert await store.pinned_identity("k" * 64) is None
        await store.pin_identity("k" * 64, "ab" * 32, 1)
        await store.pin_identity("k" * 64, "cd" * 32, 2)  # a second enrollment never replaces it
    async with MinerStore(path) as store:
        assert await store.pinned_identity("k" * 64) == "ab" * 32
        assert await store.forget_identity("k" * 64) and not await store.forget_identity("k" * 64)
        await store.pin_identity("k" * 64, "cd" * 32, 3)
        assert await store.pinned_identity("k" * 64) == "cd" * 32


async def test_store_refuses_other_schema_and_closed_use(tmp_path: Path) -> None:
    path = tmp_path / "s.sqlite3"
    async with MinerStore(path):
        pass
    async with aiosqlite.connect(path) as db:
        await db.execute("UPDATE meta SET value = '99' WHERE key = 'schema_version'")
        await db.commit()
    with pytest.raises(StoreError):
        await MinerStore(path).open()
    with pytest.raises(StoreError):
        await MinerStore(tmp_path / "x.sqlite3").pending()


SCHEMA_1 = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE leases (lease_id TEXT PRIMARY KEY, device_pub TEXT NOT NULL, gateway_nonce TEXT NOT NULL,
    expires_ms INTEGER NOT NULL, boot_id TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('open', 'ended')),
    last_seq INTEGER NOT NULL, served_ms INTEGER NOT NULL, end_reason TEXT, started_ms INTEGER NOT NULL);
INSERT INTO meta (key, value) VALUES ('schema_version', '1');
"""


async def test_a_schema_1_store_is_migrated_in_place(tmp_path: Path) -> None:
    """INC-PB-2: schema 2 keeps each lease's last receipt time; a lease from schema 1 counts its start as its last
    receipt, so a restarted host ticks it at once."""
    path = tmp_path / "s.sqlite3"
    lid = new_lease_id()
    async with aiosqlite.connect(path) as db:
        await db.executescript(SCHEMA_1)
        await db.execute("INSERT INTO leases VALUES (?, ?, ?, 10, 'b', 'open', 4, 400, NULL, 1234)",
                         (lid, "ab" * 32, "cd" * 32))
        await db.commit()
    async with MinerStore(path) as store:
        assert await store.leases() == [row(lid, last_seq=4, served_ms=400, started_ms=1234, last_t_ms=1234)]
        await store.record_receipt(lid, 5, 500, 9_999, "{}")
        assert (await store.lease(lid)).last_t_ms == 9_999  # type: ignore[union-attr]
    async with aiosqlite.connect(path) as db, db.execute("SELECT value FROM meta") as cur:
        assert await cur.fetchall() == [("2",)]


def test_gateway_clock_median() -> None:
    now = [1_000_000]
    clock = GatewayClock(now_ms=lambda: now[0])
    assert clock.offset_ms == 0 and clock.gateway_ms() == 1_000_000
    for gateway_t in (1_000_500, 1_000_510, 1_009_999, 1_000_490, 1_000_505):
        clock.observe(gateway_t, rtt_ms=20)
    assert clock.sample_count == 5
    assert clock.offset_ms == 515  # median of (510, 520, 10009, 500, 515), robust to the outlier
    for _ in range(5):
        clock.observe(999_000, rtt_ms=0)
    assert clock.offset_ms == -1_000  # only the last five count
    with pytest.raises(ValueError):
        GatewayClock(samples=0)


def test_backoff_grows_with_jitter_and_resets() -> None:
    backoff = Backoff(base_s=1.0, cap_s=8.0, rng=random.Random(1))  # noqa: S311
    delays = [backoff.next_delay() for _ in range(10)]
    assert all(0.05 <= d <= 8.0 for d in delays)
    assert backoff.attempt == 10
    caps = [min(8.0, 2.0**i) for i in range(10)]
    assert all(d <= c for d, c in zip(delays, caps, strict=True))
    backoff.reset()
    assert backoff.attempt == 0 and backoff.next_delay() <= 1.0
    with pytest.raises(ValueError):
        Backoff(base_s=0)


def test_urls_and_listen() -> None:
    assert hub_url("http://127.0.0.1:8710") == "ws://127.0.0.1:8710/v1/hub"
    assert hub_url("https://gw.example/base/") == "wss://gw.example/base/v1/hub"
    with pytest.raises(ValueError):
        hub_url("ftp://x")
    assert split_listen("127.0.0.1:8730") == ("127.0.0.1", 8730)
    assert split_listen("[::1]:1") == ("::1", 1)
    for bad in ("nohost", ":1", "h:99999", "h:x"):
        with pytest.raises(ValueError):
            split_listen(bad)


async def test_fetch_gateway_hotkey_reads_the_owner_hotkey_of_the_trust_info() -> None:
    message = trust_message(GATEWAY.hotkey_ss58, VALIDATOR_A.hotkey_ss58, 1)
    trust = TrustInfo(gateway_key=GATEWAY.hotkey_ss58, buyback_coldkey=VALIDATOR_A.hotkey_ss58,
                      owner_hotkey=MINER.hotkey_ss58, revision=1, message=message, signature="ab" * 64)

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/trust"
        return httpx.Response(200, json=trust.model_dump(mode="json"))

    hotkey = await fetch_gateway_hotkey("ws://gw", transport=httpx.MockTransport(handler))
    assert hotkey == MINER.hotkey_ss58
    for doc in ({"gateway_key": "x", "owner_hotkey": MINER.hotkey_ss58},  # not a TrustInfo
                {**trust.model_dump(mode="json"), "owner_hotkey": None}):
        bad = httpx.MockTransport(lambda r, doc=doc: httpx.Response(200, json=doc))
        with pytest.raises(LinkError):
            await fetch_gateway_hotkey("http://gw", transport=bad)


async def test_first_completed_and_taskset() -> None:
    async def boom() -> None:
        await asyncio.sleep(0.01)
        raise LinkError("x")

    forever = asyncio.Event()
    with pytest.raises(LinkError):
        await first_completed(boom(), forever.wait())
    tasks = TaskSet("t")
    tasks.spawn(forever.wait(), name="w")
    tasks.spawn(boom(), name="b")
    assert len(tasks) == 2
    await asyncio.sleep(0.05)
    assert len(tasks) == 1  # the failed one was logged and dropped
    await tasks.cancel_all()
    assert len(tasks) == 0


async def test_a_supervised_loop_is_restarted_after_a_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    """ROB-13: a long-lived loop that raises (a full disk, a bug) is logged and started again, not lost."""
    monkeypatch.setattr(Backoff, "next_delay", lambda self: 0.01)
    runs: list[int] = []
    done = asyncio.Event()

    async def loop() -> None:
        runs.append(len(runs))
        if len(runs) < 3:
            raise sqlite3.OperationalError("database is locked")
        done.set()

    tasks = TaskSet("t")
    tasks.spawn_supervised(loop, name="attest")
    await asyncio.wait_for(done.wait(), 2)
    assert runs == [0, 1, 2]
    await tasks.cancel_all()


class RecordingSink:
    def __init__(self) -> None:
        self.sent: list[object] = []
        self.changes = 0

    async def send(self, model: object) -> bool:
        self.sent.append(model)
        return True

    async def send_bytes(self, data: bytes) -> bool:
        return True

    def outbox_changed(self) -> None:
        self.changes += 1


async def test_session_manager_start_failures_and_end(tmp_path: Path) -> None:
    phones = sim_phones(None, 1, session_fail_rate=1.0)
    fleet = Fleet(phones, miner_hotkey=MINER.hotkey_ss58, host=HOST_INFO)
    await fleet.start()
    async with MinerStore(tmp_path / "s.sqlite3") as store:
        sessions = SessionManager(fleet, store, miner_hotkey=MINER.hotkey_ss58, clock=GatewayClock(),
                                  receipt_interval_s=0.1, expiry_grace_ms=500)
        sink = RecordingSink()
        sessions.set_sink(sink)
        pub = fleet.phones[0].device_pub
        assert pub is not None
        start = LeaseStart(lease_id=new_lease_id(), device_pub=pub, gateway_nonce=new_nonce_hex(),
                           expires_ms=GatewayClock().gateway_ms() + 60_000)
        await sessions.handle_start(start)
        (failed,) = sink.sent
        assert isinstance(failed, LeaseFailed) and "internal" in failed.error
        assert await store.leases() == [] and fleet.phones[0].lease_id is None
        expired = start.model_copy(update={"lease_id": new_lease_id(), "expires_ms": 1})
        await sessions.handle_start(expired)
        assert isinstance(sink.sent[-1], LeaseFailed) and sink.sent[-1].error == "lease already expired"
        await sessions.end(new_lease_id(), EndReason.RELEASED)  # unknown lease: no-op
        assert sessions.views() == []
        await sessions.close()
    await fleet.close()


def test_an_action_result_too_large_for_the_hub_is_answered_as_an_error() -> None:
    """A result with no screenshot to shrink (here a UI dump of huge texts, which a renter's page can produce) that
    would not fit the hub's message bound is answered as a device_error, never sent to close the host's socket."""
    cmd = ActionCommand(req_id="r1", lease_id=new_lease_id(), timeout_ms=1_000, action=ListElementsAction())
    elements = tuple(UiElement(ref=f"@e{i}", text="x" * 10_000, bounds=(0, 0, 1, 1)) for i in range(500))
    done = ActionDone(req_id="r1", lease_id=cmd.lease_id,
                      result=ActionResult(ok=True, action=ActionType.LIST_ELEMENTS, latency_ms=1, elements=elements))
    assert len(done.model_dump_json()) > ACTION_DONE_MAX_BYTES
    fitted = _fit_for_hub(done, cmd, time.monotonic())
    assert (fitted.req_id, fitted.lease_id) == ("r1", cmd.lease_id)
    assert not fitted.result.ok and fitted.result.error_code is ActionError.DEVICE_ERROR
    assert fitted.result.elements is None and len(fitted.model_dump_json()) < ACTION_DONE_MAX_BYTES

