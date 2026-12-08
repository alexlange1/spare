"""A minimal in-test gateway: just the endpoints the validator calls, backed by SimPhones and PeriodBuilder.

It is deliberately small and independent of ``spare.gateway`` (built in parallel). Knobs let tests make it
dishonest: tamper with a published leaf, skip or fork commitments, serve wrong receipts or candidates, drop or hang
the relay, sign the trust message with the wrong key, or restart in the middle of a lease.
"""

from __future__ import annotations

import asyncio
import contextlib
import secrets
from dataclasses import dataclass, field
from typing import Any

from fastapi import Depends, FastAPI, Header, Request
from fastapi.responses import JSONResponse, Response
from pydantic import TypeAdapter

from spare.chain.fake import FakeChain
from spare.chain.keys import KeyBundle
from spare.crypto import sr25519
from spare.ledger.leaves import Candidate, LeaseFacts, build_lease_leaf
from spare.ledger.period import PeriodBuilder
from spare.net.btauth import BtAuthError, InMemoryNonceStore, request_target, verify_headers
from spare.phones.sim import SimPhone
from spare.protocol.attest import AttestationBundle, NonceRequest, NonceResponse
from spare.protocol.common import ZERO_HASH, b64d, b64e, new_lease_id, new_nonce_hex
from spare.protocol.devices import DeviceStatus, HostInfo, Offer
from spare.protocol.leases import (
    Action,
    EndReason,
    Lease,
    LeaseCreate,
    LeaseStatus,
    ScreenshotAction,
)
from spare.protocol.ledger import (
    AllocMode,
    AvailableEntry,
    BuybackRef,
    LedgerLeaf,
    PeriodFile,
    Rail,
    commitment_payload,
)
from spare.protocol.receipts import Receipt
from spare.protocol.renter import (
    ERROR_STATUS,
    AccountCreated,
    Balance,
    ErrorBody,
    ErrorCode,
    LeaseClosed,
    Topup,
    TopupCreate,
    TopupStatus,
)
from spare.protocol.status import LedgerHead

PEPPER = b"stub-gateway-pepper-0123456789"
PRICE = 30_000
_ACTION = TypeAdapter(Action)


class ApiFailure(Exception):
    def __init__(self, code: ErrorCode, status: int, message: str = "") -> None:
        self.code, self.status, self.message = code, status, message


@dataclass
class StubPhone:
    phone: SimPhone
    miner_hotkey: str
    device_pub: str
    identity_spki: bytes
    model: str
    lease_id: str | None = None
    idle_since_ms: int = 0


@dataclass
class StubLease:
    lease: Lease
    phone: StubPhone
    receipts: list[Receipt] = field(default_factory=list)
    ticker: asyncio.Task[None] | None = None
    closed: LeaseClosed | None = None


class StubGateway:
    """State + FastAPI app of the stub gateway."""

    def __init__(self, *, chain: FakeChain, netuid: int, owner: KeyBundle, gateway_signer: Any, buyback_coldkey: str,
                 clock: Any, period_ms: int, grace_ms: int, receipt_interval_ms: int, tolerance_ms: int) -> None:
        self.chain = chain
        self.netuid = netuid
        self.owner = owner
        self.signer = gateway_signer
        self.builder = PeriodBuilder(netuid=netuid, period_ms=period_ms, signer=gateway_signer)
        self.buyback_coldkey = buyback_coldkey
        self.clock = clock
        self.period_ms = period_ms
        self.grace_ms = grace_ms
        self.receipt_interval_ms = receipt_interval_ms
        self.tolerance_ms = tolerance_ms
        self.accounts: dict[str, int] = {}
        self.phones: dict[str, StubPhone] = {}
        self.leases: dict[str, StubLease] = {}
        self.pending_leaves: dict[int, list[LedgerLeaf]] = {}
        self.receipts_by_lease: dict[str, list[Receipt]] = {}
        self.files: dict[int, PeriodFile] = {}
        self.available: dict[int, list[str]] = {}
        self.first_period = clock() // period_ms
        self.next_period = self.first_period
        self.prev_hash = ZERO_HASH
        self.relay_bundles: list[AttestationBundle] = []
        self.nonce_store = InMemoryNonceStore()
        # dishonesty knobs
        self.tamper_leases: set[str] = set()
        self.skip_commit: set[int] = set()
        self.bad_receipts: set[str] = set()
        self.withhold_receipts: set[str] = set()  # lease ids whose receipts are answered with 503
        self.extra_leaves: dict[int, list[LedgerLeaf]] = {}
        self.lease_rail = Rail.FAKE  # the rail every lease is paid from
        self.gamma_spent_cum_uusd = 0  # what the headers say the linked renters spent at the service hotkey
        self.gamma_revenue_cum = 0
        self.gamma_cum_reset: set[int] = set()  # periods whose cumulative gamma revenue starts over (a lie)
        self.restart_at: set[int] = set()  # periods that start the hash chain over (prev = zeros), as after a reset
        self.buyback_refs: dict[int, list[BuybackRef]] = {}  # burns the header of a period lists
        self.extra_candidates: dict[str, list[str]] = {}
        self.relay_up = True
        self.relay_answer: ErrorCode | None = None  # answer every relayed nonce with this error (as the gateway would)
        self.relay_delay_s = 0.0  # hold every relayed nonce this long before answering (a hung gateway)
        self.restart_loses_host = False  # the next lease request meets a restart (503) after which the lease ended
        self.trust_signer: KeyBundle | None = None
        self.head_hash_override: dict[int, str] = {}
        self.app = self._build_app()

    # ------------------------------------------------------------------ setup

    def add_phone(self, phone: SimPhone, miner_hotkey: str, device_pub: str, identity_spki: bytes, model: str) -> None:
        self.phones[device_pub] = StubPhone(phone, miner_hotkey, device_pub, identity_spki, model,
                                            idle_since_ms=self.clock())

    # ------------------------------------------------------------------ ledger

    async def close_due(self) -> list[int]:
        """Close and commit every period whose grace has passed (gateway clock)."""
        closed = []
        now = self.clock()
        while (self.next_period + 1) * self.period_ms + self.grace_ms <= now:
            period = self.next_period
            leaves = self.pending_leaves.pop(period, []) + self.extra_leaves.pop(period, [])
            entries = [AvailableEntry(pub, self.period_ms) for pub in sorted(self.phones)]  # every phone all along
            restart = period in self.restart_at
            before = 0 if period in self.gamma_cum_reset or restart else self.gamma_revenue_cum
            pf = self.builder.build(period, leaves, ZERO_HASH if restart else self.prev_hash, available=entries,
                                    up_ms=self.period_ms, buybacks=self.buyback_refs.pop(period, []),
                                    gamma_spent_cum_uusd=self.gamma_spent_cum_uusd, prev_gamma_revenue_cum_uusd=before)
            self.gamma_revenue_cum = pf.header.gamma_revenue_cum_uusd
            self.files[period] = pf
            self.available[period] = [e.entry for e in entries]
            self.prev_hash = pf.header_hash
            self.next_period += 1
            if period not in self.skip_commit:
                await self.commit(period, pf.header_hash)
            closed.append(period)
        return closed

    async def commit(self, period: int, header_hash: str) -> None:
        result = await self.chain.commit(self.netuid, commitment_payload(period, header_hash), self.owner)
        assert result.success, result.message

    # ------------------------------------------------------------------ app

    def _build_app(self) -> FastAPI:  # noqa: C901 - one route table
        app = FastAPI()
        gw = self

        @app.exception_handler(ApiFailure)
        async def failure(_: Request, exc: ApiFailure) -> JSONResponse:
            body = ErrorBody(error=exc.code, message=exc.message or exc.code.value)
            return JSONResponse(body.model_dump(mode="json"), status_code=exc.status)

        def account(authorization: str = Header(default="")) -> str:
            key = authorization.removeprefix("Bearer ").strip()
            if key not in gw.accounts:
                raise ApiFailure(ErrorCode.UNAUTHORIZED, 401)
            return key

        @app.post("/v1/accounts")
        async def create_account() -> dict[str, str]:
            key = "spk_" + secrets.token_hex(20)
            gw.accounts[key] = 0
            return AccountCreated(account_id="acct_" + secrets.token_hex(8), api_key=key).model_dump()

        @app.get("/v1/balance")
        async def balance(key: str = Depends(account)) -> dict[str, Any]:
            amount = gw.accounts[key]
            return Balance(balance_uusd=amount, reserved_uusd=0, available_uusd=amount,
                           daily_spend_cap_uusd=10**9).model_dump()

        @app.post("/v1/topups")
        async def topup(body: TopupCreate, key: str = Depends(account)) -> dict[str, Any]:
            gw.accounts[key] += body.amount_uusd
            return Topup(topup_id="tu_" + secrets.token_hex(8), rail=body.rail, status=TopupStatus.CREDITED,
                         amount_uusd=body.amount_uusd, credited_uusd=body.amount_uusd).model_dump(mode="json")

        @app.get("/v1/devices")
        async def devices(key: str = Depends(account)) -> list[dict[str, Any]]:
            out = []
            for p in gw.phones.values():
                spec = await p.phone.spec()
                out.append(Offer(device_pub=p.device_pub, manufacturer=spec.manufacturer, model=spec.model,
                                 model_slug=spec.model_slug, android_release=spec.android_release, country="DE",
                                 screen=spec.screen, price_uusd_per_min=PRICE,
                                 status=DeviceStatus.LEASED if p.lease_id else DeviceStatus.AVAILABLE,
                                 idle_since_ms=p.idle_since_ms).model_dump(mode="json"))
            return out

        @app.post("/v1/leases")
        async def create_lease(body: LeaseCreate, key: str = Depends(account)) -> dict[str, Any]:
            return (await gw._start(body, key)).model_dump(mode="json")

        @app.get("/v1/leases/{lease_id}")
        async def get_lease(lease_id: str, key: str = Depends(account)) -> dict[str, Any]:
            await gw._restart(lease_id)
            state = gw._lease(lease_id)
            return (state.closed or state.lease).model_dump(mode="json")

        @app.post("/v1/leases/{lease_id}/actions")
        async def action(lease_id: str, request: Request, key: str = Depends(account)) -> dict[str, Any]:
            await gw._restart(lease_id)
            state = gw._active(lease_id)
            result = await state.phone.phone.perform(_ACTION.validate_python(await request.json()), 3.0)
            return result.model_dump(mode="json")

        @app.get("/v1/leases/{lease_id}/screenshot")
        async def screenshot(lease_id: str, key: str = Depends(account)) -> Response:
            state = gw._active(lease_id)
            result = await state.phone.phone.perform(ScreenshotAction(), 3.0)
            if not result.ok or result.image_jpeg_b64 is None:
                raise ApiFailure(ErrorCode.DEVICE_LOST, 410)
            return Response(b64d(result.image_jpeg_b64), media_type="image/jpeg")

        @app.delete("/v1/leases/{lease_id}")
        async def release(lease_id: str, key: str = Depends(account)) -> dict[str, Any]:
            return (await gw._end(lease_id, EndReason.RELEASED)).model_dump(mode="json")

        @app.get("/v1/ledger/head")
        async def head() -> dict[str, Any]:
            if not gw.files:
                raise ApiFailure(ErrorCode.LEASE_NOT_FOUND, 404, "no closed period")
            period = max(gw.files)
            header_hash = gw.head_hash_override.get(period, gw.files[period].header_hash)
            return LedgerHead(period=period, header_hash=header_hash, committed=True).model_dump()

        @app.get("/v1/ledger/periods/{period}")
        async def period_file(period: int) -> dict[str, Any]:
            if period not in gw.files:
                raise ApiFailure(ErrorCode.LEASE_NOT_FOUND, 404)
            return gw.files[period].model_dump(mode="json")

        @app.get("/v1/ledger/periods/{period}/available")
        async def available(period: int) -> list[str]:
            if period not in gw.available:
                raise ApiFailure(ErrorCode.LEASE_NOT_FOUND, 404)
            return gw.available[period]

        @app.get("/v1/ledger/periods/{period}/leaves/{index}/receipts")
        async def receipts(period: int, index: int) -> list[dict[str, Any]]:
            leaf = gw._leaf(period, index)
            if leaf.lease_id in gw.withhold_receipts:
                raise ApiFailure(ErrorCode.INTERNAL, 503, "withheld")
            rs = gw.receipts_by_lease.get(leaf.lease_id, [])
            if leaf.lease_id in gw.bad_receipts:
                rs = rs[:-1]
            return [r.model_dump(mode="json") for r in rs]

        @app.get("/v1/ledger/periods/{period}/leaves/{index}/candidates")
        async def candidates(period: int, index: int) -> list[str]:
            leaf = gw._leaf(period, index)
            return gw.extra_candidates.get(leaf.lease_id, [f"{leaf.device_pub}|0"])

        @app.get("/v1/trust")
        async def trust() -> dict[str, Any]:
            message = f"spare-trust:gateway_key:{gw.signer.ss58_address}:buyback:{gw.buyback_coldkey}:1"
            signer = gw.trust_signer or gw.owner
            return {"message": message, "signature": sr25519.sign(signer.coldkey, message.encode()),
                    "gateway_key": gw.signer.ss58_address, "revision": 1}

        @app.post("/v1/relay/nonce")
        async def relay_nonce(request: Request) -> dict[str, Any]:
            await gw._relay_auth(request)
            if not gw.relay_up:
                raise ApiFailure(ErrorCode.INTERNAL, 503)
            if gw.relay_answer is not None:
                raise ApiFailure(gw.relay_answer, ERROR_STATUS[gw.relay_answer], "scripted relay answer")
            await asyncio.sleep(gw.relay_delay_s)
            body = NonceRequest.model_validate_json(await request.body())
            phone = gw.phones.get(body.device_pub)
            if phone is None:
                raise ApiFailure(ErrorCode.DEVICE_LOST, 410)
            try:
                sig = await phone.phone.sign_nonce(body.nonce, body.validator_hotkey)
            except Exception:
                raise ApiFailure(ErrorCode.ACTION_TIMEOUT, 504) from None
            return NonceResponse(device_pub=body.device_pub, nonce=body.nonce, signature=b64e(sig)).model_dump()

        @app.get("/v1/relay/bundles")
        async def relay_bundles(request: Request) -> list[dict[str, Any]]:
            await gw._relay_auth(request)
            return [b.model_dump(mode="json") for b in gw.relay_bundles]

        return app

    async def _relay_auth(self, request: Request) -> None:
        try:
            verify_headers(request.headers, await request.body(), method=request.method, path=request_target(request),
                           self_hotkey_ss58=self.owner.hotkey_ss58, nonce_store=self.nonce_store)
        except BtAuthError as exc:
            raise ApiFailure(ErrorCode.UNAUTHORIZED, exc.status_code, exc.detail) from None

    async def _restart(self, lease_id: str) -> None:
        """``restart_loses_host``: this request fails while the gateway restarts, and the lease ends ``DEVICE_LOST``
        (its phone's host was not back within the grace)."""
        if self.restart_loses_host and lease_id in self.leases and self.leases[lease_id].closed is None:
            self.restart_loses_host = False
            await self._end(lease_id, EndReason.DEVICE_LOST)
            raise ApiFailure(ErrorCode.INTERNAL, 503, "restarting")

    def _lease(self, lease_id: str) -> StubLease:
        state = self.leases.get(lease_id)
        if state is None:
            raise ApiFailure(ErrorCode.LEASE_NOT_FOUND, 404)
        return state

    def _active(self, lease_id: str) -> StubLease:
        state = self._lease(lease_id)
        if state.closed is not None:
            raise ApiFailure(ErrorCode.LEASE_NOT_ACTIVE, 409)
        return state

    def _leaf(self, period: int, index: int) -> LedgerLeaf:
        pf = self.files.get(period)
        if pf is None or not 0 <= index < len(pf.leaves):
            raise ApiFailure(ErrorCode.LEASE_NOT_FOUND, 404)
        return pf.leaves[index]

    async def _start(self, body: LeaseCreate, key: str) -> Lease:
        phone = self.phones.get(body.device_pub or "")
        if phone is None or phone.lease_id is not None:
            raise ApiFailure(ErrorCode.NO_DEVICE_AVAILABLE, 409)
        spec = await phone.phone.spec()
        lease_id, nonce, now = new_lease_id(), new_nonce_hex(), self.clock()
        lease = Lease(lease_id=lease_id, status=LeaseStatus.ACTIVE, device_pub=phone.device_pub, model=spec.model,
                      country="DE", screen=spec.screen, price_uusd_per_min=PRICE,
                      reserved_uusd=PRICE * body.max_minutes, gateway_nonce=nonce, created_ms=now, started_ms=now,
                      expires_ms=now + body.max_minutes * 60_000)
        state = StubLease(lease, phone)
        self.leases[lease_id] = state
        try:
            state.receipts.append(await phone.phone.start_session(lease_id, nonce, phone.miner_hotkey))
        except Exception:
            failed = lease.model_copy(update={"status": LeaseStatus.FAILED, "ended_ms": now,
                                              "end_reason": EndReason.PROVISIONING_FAILED})
            state.lease = failed
            state.closed = LeaseClosed(lease=failed, leaf=None, receipts=[])
            return failed
        phone.lease_id = lease_id
        state.ticker = asyncio.create_task(self._tick(state))
        return lease

    async def _tick(self, state: StubLease) -> None:
        while True:
            await asyncio.sleep(self.receipt_interval_ms / 1000 * 0.8)
            try:
                state.receipts.append(await state.phone.phone.tick(state.lease.lease_id, len(state.receipts)))
            except Exception:  # the session is gone (reboot, failure): the lease will end without more ticks
                return

    async def _end(self, lease_id: str, reason: EndReason) -> LeaseClosed:
        state = self._lease(lease_id)
        if state.closed is not None:
            return state.closed
        if state.ticker is not None:
            state.ticker.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await state.ticker
        end = await state.phone.phone.end_session(lease_id)
        if end is not None:
            state.receipts.append(end)
        end_ms = max(self.clock(), state.lease.started_ms or 0)
        start_ms = state.lease.started_ms or end_ms
        facts = LeaseFacts(lease_id=lease_id, miner_hotkey=state.phone.miner_hotkey, device_pub=state.phone.device_pub,
                           gateway_nonce=state.lease.gateway_nonce, renter_ref="acct_validator", rail=self.lease_rail,
                           rail_ref="tu_x", price_uusd_per_min=PRICE, metered_ms=end_ms - start_ms,
                           start_ms=start_ms, end_ms=end_ms, demand_class=state.phone.model.lower().replace(" ", "-"),
                           alloc=AllocMode.DEVICE, candidates=(Candidate(state.phone.device_pub, 0),))
        built = build_lease_leaf(facts, state.receipts, identity_spki_der=state.phone.identity_spki, pepper=PEPPER,
                                 period_ms=self.period_ms, receipt_interval_ms=self.receipt_interval_ms,
                                 tolerance_ms=self.tolerance_ms)
        published = built.leaf
        if lease_id in self.tamper_leases:
            billed = max(0, published.billed_ms - 1000)
            published = published.model_copy(update={"billed_ms": billed, "amount_uusd": billed * PRICE // 60_000})
        self.pending_leaves.setdefault(published.period, []).append(published)
        self.receipts_by_lease[lease_id] = list(built.receipts)
        ended = state.lease.model_copy(update={"status": LeaseStatus.ENDED, "ended_ms": end_ms, "end_reason": reason,
                                               "billed_ms": built.leaf.billed_ms, "cost_uusd": built.leaf.amount_uusd})
        state.lease = ended
        state.closed = LeaseClosed(lease=ended, leaf=built.leaf, receipts=list(built.receipts))
        state.phone.lease_id = None
        state.phone.idle_since_ms = end_ms
        return state.closed

    async def aclose(self) -> None:
        for state in self.leases.values():
            if state.ticker is not None:
                state.ticker.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await state.ticker


def host_info() -> HostInfo:
    return HostInfo(country="DE")


__all__ = ["StubGateway", "host_info"]
