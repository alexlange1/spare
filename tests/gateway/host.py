"""A minimal miner host for gateway tests: real SimPhones speaking the hub protocol over a real WebSocket.

It does what ``spare.miner`` will do, in the smallest form the gateway tests need: announce phones, push
bundles for the current attestation period, run sessions (start, ticks, end), perform actions, sign nonces,
stream frames, drop and reconnect (replaying buffered receipts). Fault switches let tests misbehave.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import time
from dataclasses import dataclass, field
from typing import Any

import websockets
from pydantic import TypeAdapter

from spare.chain.adapter import ChainAdapter
from spare.chain.keys import KeyBundle
from spare.net.btauth import websocket_headers
from spare.phones.sim import SimPhone
from spare.protocol.attest import AttestationBundle, anchor_block
from spare.protocol.common import WireModel, b64d, b64e
from spare.protocol.devices import DeviceAnnouncement, DeviceStatus, HostInfo
from spare.protocol.hub import (
    ActionCommand,
    ActionDone,
    BundlePush,
    DeviceUpdate,
    GatewayMessage,
    Hello,
    LeaseEnded,
    LeaseExpiry,
    LeaseFailed,
    LeaseReady,
    LeaseStart,
    LeaseStop,
    NonceSigned,
    OpenLease,
    Ping,
    Pong,
    ReceiptPush,
    SignNonce,
    StreamControl,
    Welcome,
    encode_frame,
)
from spare.protocol.leases import EndReason
from spare.protocol.receipts import Receipt

_GATEWAY_MESSAGE = TypeAdapter(GatewayMessage)


@dataclass
class Session:
    lease_id: str
    phone: SimPhone
    device_pub: str
    last_seq: int = 0
    served_ms: int = 0
    expires_ms: int = 0
    ticker: asyncio.Task[None] | None = None
    streamer: asyncio.Task[None] | None = None


@dataclass
class Faults:
    tamper_receipts: bool = False  # corrupt the signature of TICK receipts
    refuse_sessions: bool = False  # answer LeaseStart with LeaseFailed
    ignore_actions: bool = False  # never answer ActionCommand
    stop_ticks: bool = False  # stop sending tick receipts
    refuse_nonces: bool = False  # answer SignNonce without a signature (the phone refused)


@dataclass
class TestHost:
    """One miner host with its phones."""

    __test__ = False  # not a pytest class

    ws_url: str
    miner: KeyBundle
    owner_hotkey: str
    phones: list[SimPhone]
    chain: ChainAdapter
    attest_period_blocks: int
    receipt_interval_s: float
    country: str = "DE"
    faults: Faults = field(default_factory=Faults)
    sessions: dict[str, Session] = field(default_factory=dict)
    outbox: list[WireModel] = field(default_factory=list)
    welcome: Welcome | None = None
    received: list[WireModel] = field(default_factory=list)
    _ws: Any = None
    _reader: asyncio.Task[None] | None = None
    _tasks: set[asyncio.Task[Any]] = field(default_factory=set)
    _chains: dict[str, list[bytes]] = field(default_factory=dict)

    @property
    def hotkey(self) -> str:
        return self.miner.hotkey_ss58

    @property
    def device_pubs(self) -> list[str]:
        return [p.agent.device_pub for p in self.phones]

    def phone(self, device_pub: str) -> SimPhone:
        return next(p for p in self.phones if p.agent.device_pub == device_pub)

    @property
    def connected(self) -> bool:
        return self._ws is not None

    # ------------------------------------------------------------------ lifecycle

    async def start(self) -> Welcome:
        for phone in self.phones:
            await phone.open()
            self._chains[phone.transport_id] = await phone.identity_chain(self.hotkey)
        return await self.connect()

    async def announcement(self, phone: SimPhone, status: DeviceStatus | None = None) -> DeviceAnnouncement:
        busy = any(s.phone is phone for s in self.sessions.values())
        return DeviceAnnouncement(
            device_pub=phone.agent.device_pub, spec=await phone.spec(), host=HostInfo(country=self.country),
            status=status or (DeviceStatus.LEASED if busy else DeviceStatus.AVAILABLE),
            identity_chain=[b64e(c) for c in self._chains[phone.transport_id]])

    async def hello(self) -> Hello:
        return Hello(miner_hotkey=self.hotkey, host_version="test-host", boot_ms=1,
                     devices=[await self.announcement(p) for p in self.phones],
                     open_leases=[OpenLease(lease_id=s.lease_id, device_pub=s.device_pub, last_seq=s.last_seq,
                                            served_ms=s.served_ms) for s in self.sessions.values()])

    async def open_socket(self) -> Any:
        headers = websocket_headers(self.miner, self.ws_url, receiver_ss58=self.owner_hotkey)
        return await websockets.connect(self.ws_url, additional_headers=headers, max_size=16 * 1024 * 1024)

    async def connect(self) -> Welcome:
        """(Re)connect: Hello, Welcome, end sessions the gateway dropped, replay the outbox, push bundles."""
        ws = await self.open_socket()
        await ws.send((await self.hello()).model_dump_json())
        welcome = _GATEWAY_MESSAGE.validate_json(await asyncio.wait_for(ws.recv(), 5))
        assert isinstance(welcome, Welcome)
        self.welcome = welcome
        self._ws = ws
        for lease_id in [lid for lid in self.sessions if lid not in welcome.open_leases]:
            await self._end_session(lease_id, EndReason.DEVICE_LOST, notify=False)
        pending, self.outbox = self.outbox, []
        for message in pending:
            await self.send(message)
        await self.push_bundles()
        self._reader = asyncio.create_task(self._read(ws))
        return welcome

    async def drop(self) -> None:
        """Lose the connection abruptly (sessions keep running on the phones)."""
        ws, self._ws = self._ws, None
        if self._reader is not None:
            self._reader.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._reader
        if ws is not None:
            with contextlib.suppress(Exception):
                await ws.close()

    async def stop(self) -> None:
        for lease_id in list(self.sessions):
            await self._end_session(lease_id, EndReason.HOST_ERROR, notify=False)
        await self.drop()
        for task in list(self._tasks):
            task.cancel()
        for task in list(self._tasks):
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        for phone in self.phones:
            await phone.close()

    # ------------------------------------------------------------------ sending

    async def send(self, message: WireModel) -> None:
        """Send, or buffer receipts and lease ends while disconnected."""
        if self._ws is None:
            if isinstance(message, ReceiptPush | LeaseEnded):
                self.outbox.append(message)
            return
        try:
            await self._ws.send(message.model_dump_json())
        except websockets.ConnectionClosed:
            if isinstance(message, ReceiptPush | LeaseEnded):
                self.outbox.append(message)

    async def send_raw(self, text: str | bytes) -> None:
        assert self._ws is not None
        await self._ws.send(text)

    async def bundle(self, phone: SimPhone) -> AttestationBundle:
        head = await self.chain.current_block()
        period = head // self.attest_period_blocks
        anchor = anchor_block(period, self.attest_period_blocks)
        block_hash = await self.chain.block_hash(anchor)
        proof = await phone.serial_attestation(block_hash, self.hotkey)
        return AttestationBundle(
            miner_hotkey=self.hotkey, device_pub=phone.agent.device_pub, attest_period=period, anchor_block=anchor,
            anchor_block_hash=block_hash, identity_chain=[b64e(c) for c in self._chains[phone.transport_id]],
            serial_chain=[b64e(c) for c in proof.serial_chain], identity_sig=b64e(proof.identity_sig),
            host=HostInfo(country=self.country), created_ms=int(time.time() * 1000))

    async def push_bundles(self) -> None:
        for phone in self.phones:
            await self.send(BundlePush(bundle=await self.bundle(phone)))

    # ------------------------------------------------------------------ reading

    async def _read(self, ws: Any) -> None:
        try:
            async for raw in ws:
                if isinstance(raw, bytes):
                    continue
                message = _GATEWAY_MESSAGE.validate_json(raw)
                self.received.append(message)
                self._spawn(self._handle(message))
        except websockets.ConnectionClosed:
            pass
        finally:
            if self._ws is ws:
                self._ws = None

    def _spawn(self, coro: Any) -> None:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _handle(self, message: WireModel) -> None:
        if isinstance(message, LeaseStart):
            await self._start_session(message)
        elif isinstance(message, ActionCommand):
            if self.faults.ignore_actions:
                return
            session = self.sessions.get(message.lease_id)
            if session is None:
                return
            result = await session.phone.perform(message.action, message.timeout_ms / 1000)
            await self.send(ActionDone(req_id=message.req_id, lease_id=message.lease_id, result=result))
        elif isinstance(message, LeaseStop):
            await self._end_session(message.lease_id, message.reason, notify=True)
        elif isinstance(message, LeaseExpiry):
            if message.lease_id in self.sessions:
                self.sessions[message.lease_id].expires_ms = message.expires_ms
        elif isinstance(message, SignNonce):
            if self.faults.refuse_nonces:
                await self.send(NonceSigned(req_id=message.req_id, device_pub=message.device_pub, nonce=message.nonce,
                                            error="device_error: refused by test"))
                return
            phone = self.phone(message.device_pub)
            signature = await phone.sign_nonce(message.nonce, message.validator_hotkey)
            await self.send(NonceSigned(req_id=message.req_id, device_pub=message.device_pub, nonce=message.nonce,
                                        signature=b64e(signature)))
        elif isinstance(message, StreamControl):
            await self._stream(message)
        elif isinstance(message, Ping):
            await self.send(Pong(t_ms=int(time.time() * 1000), echo_t_ms=message.t_ms))

    # ------------------------------------------------------------------ sessions

    async def _start_session(self, message: LeaseStart) -> None:
        phone = self.phone(message.device_pub)
        if self.faults.refuse_sessions:
            await self.send(LeaseFailed(lease_id=message.lease_id, error="refused by test"))
            return
        receipt = await phone.start_session(message.lease_id, message.gateway_nonce, self.hotkey)
        session = Session(lease_id=message.lease_id, phone=phone, device_pub=message.device_pub,
                          expires_ms=message.expires_ms)
        self.sessions[message.lease_id] = session
        screen = (await phone.spec()).screen
        await self.send(LeaseReady(lease_id=message.lease_id, device_pub=message.device_pub, screen=screen,
                                   start_receipt=receipt))
        session.ticker = asyncio.create_task(self._tick(session))

    async def _tick(self, session: Session) -> None:
        while True:
            await asyncio.sleep(self.receipt_interval_s)
            if self.faults.stop_ticks:
                continue
            receipt = await session.phone.tick(session.lease_id, session.last_seq + 1)
            session.last_seq, session.served_ms = receipt.body.seq, receipt.body.served_ms
            if self.faults.tamper_receipts:
                receipt = tampered(receipt)
            await self.send(ReceiptPush(lease_id=session.lease_id, receipt=receipt))

    async def _end_session(self, lease_id: str, reason: EndReason, *, notify: bool) -> None:
        session = self.sessions.pop(lease_id, None)
        if session is None:
            return
        for task in (session.ticker, session.streamer):
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        receipt = await session.phone.end_session(lease_id)
        if receipt is not None:
            session.last_seq = receipt.body.seq
        if notify:
            await self.send(LeaseEnded(lease_id=lease_id, reason=reason, last_seq=session.last_seq,
                                       end_receipt=receipt))
        if self._ws is not None:  # the phone is free again
            await self.send(DeviceUpdate(device=await self.announcement(session.phone)))

    async def _stream(self, message: StreamControl) -> None:
        session = self.sessions.get(message.lease_id)
        if session is None:
            return
        if session.streamer is not None:
            session.streamer.cancel()
            session.streamer = None
        if message.enabled:
            session.streamer = asyncio.create_task(self._frames(session, 1 / message.fps))

    async def _frames(self, session: Session, every_s: float) -> None:
        while True:
            jpeg = await session.phone.frame(max_size=320, quality=40)
            if self._ws is not None:
                with contextlib.suppress(websockets.ConnectionClosed):
                    await self._ws.send(encode_frame(session.lease_id, int(time.time() * 1000), jpeg))
            await asyncio.sleep(every_s)


def tampered(receipt: Receipt) -> Receipt:
    """The same receipt with a corrupted signature (flip the last DER byte)."""
    sig = bytearray(b64d(receipt.sig))
    sig[-1] ^= 0x01
    return Receipt(body=receipt.body, sig=b64e(bytes(sig)))


def as_json(message: WireModel) -> str:
    return json.dumps(message.model_dump(mode="json"))
