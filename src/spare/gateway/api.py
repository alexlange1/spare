"""Renter REST API (ARCHITECTURE §7): accounts, balance, top-ups, offers, leases, actions, live screen.

Every route except account creation and the Stripe webhook needs ``Authorization: Bearer spk_...``. Errors
are :class:`~spare.protocol.renter.ErrorBody` with the status from ``ERROR_STATUS``. Sign-ups are rate-limited per
client address (an IPv6 address by its /64) and in total; top-ups, gamma link requests and view tickets per account
(``RATE_LIMITED``).
"""

from typing import Annotated

from fastapi import APIRouter, Body, Depends, Query, Request, WebSocket
from fastapi import Path as PathParam
from fastapi.responses import Response

from ..net.ratelimit import TokenBucket, address_key
from ..protocol.common import CountryCode, Slug, b64d
from ..protocol.devices import Offer
from ..protocol.leases import Action, ActionResult, Lease, LeaseCreate, LeaseExtend
from ..protocol.renter import (
    AccountCreated,
    Balance,
    ErrorCode,
    GammaChallenge,
    GammaLink,
    GammaLinkRequest,
    LeaseClosed,
    Topup,
    TopupCreate,
    ViewTicket,
)
from .auth import Account
from .context import Gateway
from .errors import ApiError
from .rails import load_topup
from .registry import DeviceFilter

LEASE_ID = PathParam(pattern=r"^ls_[0-9a-f]{24}$")
MAX_WEBHOOK_BYTES = 1024 * 1024  # Stripe events are a few KiB; the app's default cap is smaller


def renter_router(gw: Gateway) -> APIRouter:
    router = APIRouter(prefix="/v1", tags=["renter"])
    AccountDep = Annotated[Account, Depends(gw.auth.dependency)]  # noqa: N806
    signups = TokenBucket(rate_per_s=0.5, burst=20)  # per client address (IPv6 by its /64)
    new_accounts = TokenBucket(rate_per_s=5, burst=100)  # all sign-ups together
    gamma_links = TokenBucket(rate_per_s=0.2, burst=10)  # per account: challenges and links (a link checks a signature)
    topups = TokenBucket(rate_per_s=0.1, burst=5)  # per account: a card top-up opens a Stripe Checkout session
    view_tickets = TokenBucket(rate_per_s=1, burst=10)  # per account

    def limit(bucket: TokenBucket, key: str, message: str) -> None:
        if not bucket.allow(key):
            raise ApiError(ErrorCode.RATE_LIMITED, message)

    @router.post("/accounts", response_model=AccountCreated)
    async def create_account(request: Request) -> AccountCreated:
        limit(signups, address_key(request.client.host if request.client else None),
              "too many new accounts from this address")
        limit(new_accounts, "all", "too many new accounts, try again later")
        return await gw.auth.create_account()

    @router.get("/balance", response_model=Balance)
    async def balance(account: AccountDep) -> Balance:
        return await gw.billing.balance(account.account_id)

    @router.post("/topups", response_model=Topup)
    async def create_topup(account: AccountDep, body: TopupCreate) -> Topup:
        rail = gw.rails[body.rail]
        if body.rail not in gw.settings.gateway.rails or not rail.enabled:
            raise ApiError(ErrorCode.RAIL_DISABLED, f"the {body.rail.value} rail is not enabled on this gateway")
        limit(topups, account.account_id, "too many top-ups, slow down")
        return await rail.create_topup(account, body.amount_uusd)

    @router.get("/topups/{topup_id}", response_model=Topup)
    async def get_topup(account: AccountDep, topup_id: Annotated[str, PathParam(pattern=r"^tu_[0-9a-f]{16}$")],
                        ) -> Topup:
        async with gw.db.read() as tx:
            owner = await tx.scalar("SELECT account_id FROM topups WHERE topup_id=?", (topup_id,))
            topup = await load_topup(tx, topup_id) if owner == account.account_id else None
        if topup is None:
            raise ApiError(ErrorCode.LEASE_NOT_FOUND, "no such top-up")
        return topup

    @router.post("/rails/gamma/challenge", response_model=GammaChallenge)
    async def gamma_challenge(account: AccountDep) -> GammaChallenge:
        limit(gamma_links, account.account_id, "too many gamma link requests, slow down")
        return gw.gamma.challenge(account)

    @router.post("/rails/gamma/link", response_model=GammaLink)
    async def gamma_link(account: AccountDep, body: GammaLinkRequest) -> GammaLink:
        limit(gamma_links, account.account_id, "too many gamma link requests, slow down")
        return await gw.gamma.link(account, body)

    @router.post("/stripe/webhook", include_in_schema=False, max_body_size=MAX_WEBHOOK_BYTES)
    async def stripe_webhook(request: Request) -> dict[str, str]:
        payload = await request.body()
        outcome = await gw.card.handle_webhook(payload, request.headers.get("stripe-signature"))
        return {"received": "true", "outcome": outcome}

    @router.get("/devices", response_model=list[Offer])
    async def devices(account: AccountDep, model: Annotated[Slug | None, Query()] = None,
                      country: Annotated[CountryCode | None, Query()] = None,
                      android_min: Annotated[int | None, Query(ge=12, le=100)] = None,
                      ) -> list[Offer]:
        return gw.registry.offers(DeviceFilter(model=model, country=country, android_min=android_min))

    @router.post("/leases", response_model=Lease)
    async def create_lease(account: AccountDep, body: LeaseCreate) -> Lease:
        return await gw.leases.create(account, body)

    @router.get("/leases/{lease_id}", response_model=Lease | LeaseClosed)
    async def get_lease(account: AccountDep, lease_id: Annotated[str, LEASE_ID],
                        ) -> Lease | LeaseClosed:
        return await gw.leases.get(account, lease_id)

    @router.post("/leases/{lease_id}/extend", response_model=Lease)
    async def extend_lease(account: AccountDep, lease_id: Annotated[str, LEASE_ID], body: LeaseExtend,
                           ) -> Lease:
        return await gw.leases.extend(account, lease_id, body.minutes)

    @router.post("/leases/{lease_id}/actions", response_model=ActionResult)
    async def act(account: AccountDep, lease_id: Annotated[str, LEASE_ID], action: Annotated[Action, Body()],
                  ) -> ActionResult:
        return await gw.leases.act(account, lease_id, action)

    @router.get("/leases/{lease_id}/screenshot", response_class=Response,
                responses={200: {"content": {"image/jpeg": {}}}})
    async def screenshot(account: AccountDep, lease_id: Annotated[str, LEASE_ID],
                         max_size: Annotated[int, Query(ge=64, le=4096)] = 1024,
                         quality: Annotated[int, Query(ge=10, le=95)] = 75,
                         ) -> Response:
        result = await gw.leases.screenshot(account, lease_id, max_size=max_size, quality=quality)
        assert result.image_jpeg_b64 is not None and result.screenshot is not None
        meta = result.screenshot
        return Response(content=b64d(result.image_jpeg_b64), media_type="image/jpeg", headers={
            "X-Screen-Width": str(meta.screen_width), "X-Screen-Height": str(meta.screen_height),
            "Cache-Control": "no-store"})

    @router.post("/leases/{lease_id}/view-ticket", response_model=ViewTicket)
    async def view_ticket(account: AccountDep, lease_id: Annotated[str, LEASE_ID]) -> ViewTicket:
        limit(view_tickets, account.account_id, "too many view tickets, slow down")
        await gw.leases.check_viewer(account, lease_id)
        return gw.streams.issue(lease_id)

    @router.websocket("/leases/{lease_id}/stream")
    async def stream(ws: WebSocket, lease_id: str) -> None:
        await gw.streams.serve(ws, lease_id)

    @router.delete("/leases/{lease_id}", response_model=LeaseClosed)
    async def release(account: AccountDep, lease_id: Annotated[str, LEASE_ID]) -> LeaseClosed:
        return await gw.leases.release(account, lease_id)

    return router
