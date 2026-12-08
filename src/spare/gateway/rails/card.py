"""The card rail: prepaid Stripe Checkout top-ups through plain HTTPS calls (no Stripe SDK).

* ``create_topup`` creates a Checkout Session (``mode=payment``, one line item in USD, our ``topup_id`` as
  ``client_reference_id`` and metadata, ``Idempotency-Key`` = ``topup_id``) and returns its URL. The renter's
  human pays on Stripe's page. A renter's first card top-up requests 3-D Secure (``request_three_d_secure=any``),
  which usually moves fraud-chargeback liability to the card issuer.
* ``POST /v1/stripe/webhook`` delivers events. The signature is checked as Stripe documents it: the
  ``Stripe-Signature`` header carries ``t=<unix seconds>`` and one or more ``v1=<hex>``; the expected value
  is ``HMAC-SHA256(webhook_secret, "<t>.<raw body>")``; the timestamp must be within 300 s. Each event id is
  processed once (``stripe_events``). ``checkout.session.completed`` / ``async_payment_succeeded`` with
  ``payment_status == "paid"`` credit the top-up; ``expired`` / ``async_payment_failed`` mark it failed.
  ``charge.refunded`` and ``charge.dispute.created`` take the money back from the renter's balance and card leases
  (:mod:`spare.gateway.refunds`); a dispute also freezes the account.

The rail is disabled (``RAIL_DISABLED``) unless it is listed in ``GatewayConfig.rails`` and both secret files
are configured. Secrets are never logged.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import httpx

from ...config import Settings
from ...protocol.common import UUSD_PER_USD
from ...protocol.ledger import Rail
from ...protocol.renter import ErrorCode, Topup, TopupStatus
from .. import refunds
from ..auth import Account
from ..billing import Billing
from ..db import Database, Tx
from ..errors import ApiError
from ..util import Clock
from .base import insert_topup, new_topup_id

log = logging.getLogger(__name__)

STRIPE_API = "https://api.stripe.com"
SIGNATURE_TOLERANCE_S = 300
UUSD_PER_CENT = UUSD_PER_USD // 100
MIN_TOPUP_UUSD = 50 * UUSD_PER_CENT  # Stripe's USD minimum charge
CHECKOUT_TTL_S = 30 * 60
PAID_EVENTS = frozenset({"checkout.session.completed", "checkout.session.async_payment_succeeded"})
FAILED_EVENTS = frozenset({"checkout.session.expired", "checkout.session.async_payment_failed"})
REFUNDED_EVENT = "charge.refunded"
DISPUTED_EVENT = "charge.dispute.created"


class WebhookSignatureError(ValueError):
    """The webhook payload is not signed by Stripe with our secret (or the signature is too old)."""


def stripe_signature(payload: bytes, secret: str, timestamp: int) -> str:
    """The ``v1`` signature Stripe computes for ``payload`` at ``timestamp`` (also used by tests)."""
    signed = str(timestamp).encode("ascii") + b"." + payload
    return hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()


def verify_stripe_signature(payload: bytes, header: str | None, secret: str, *,
                            tolerance_s: int = SIGNATURE_TOLERANCE_S, now_s: int | None = None) -> None:
    """Check a ``Stripe-Signature`` header (``t=...,v1=...``) for ``payload``.

    Raises:
        WebhookSignatureError: missing or malformed header, no matching ``v1`` signature, or a timestamp
            outside ``tolerance_s``.
    """
    if not header:
        raise WebhookSignatureError("missing Stripe-Signature header")
    timestamp: int | None = None
    candidates: list[str] = []
    for part in header.split(","):
        key, _, value = part.strip().partition("=")
        if key == "t":
            try:
                timestamp = int(value)
            except ValueError:
                raise WebhookSignatureError("malformed timestamp") from None
        elif key == "v1":
            candidates.append(value)
    if timestamp is None or not candidates:
        raise WebhookSignatureError("no timestamp or v1 signature in the header")
    expected = stripe_signature(payload, secret, timestamp)
    if not any(hmac.compare_digest(expected, candidate) for candidate in candidates):
        raise WebhookSignatureError("no v1 signature matches")
    now = int(time.time()) if now_s is None else now_s
    if abs(now - timestamp) > tolerance_s:
        raise WebhookSignatureError("signature timestamp outside the tolerance")


def _read_secret(path: Path | None) -> str | None:
    if path is None:
        return None
    try:
        value = Path(path).read_text().strip()
    except OSError as exc:
        log.warning("cannot read a Stripe secret file: %s", type(exc).__name__, extra={"event": "stripe_secret"})
        return None
    return value or None


class CardRail:
    """Stripe Checkout top-ups and webhook crediting."""

    rail = Rail.CARD

    def __init__(self, settings: Settings, db: Database, billing: Billing, clock: Clock, *,
                 ledger_lock: asyncio.Lock, min_open_ms: Callable[[], int],
                 transport: httpx.AsyncBaseTransport | None = None, api_base: str = STRIPE_API) -> None:
        self._settings = settings
        self._db = db
        self._billing = billing
        self._clock = clock
        self._ledger_lock = ledger_lock  # refunds write adjustment leaves: never into a period that is closing
        self._min_open_ms = min_open_ms
        self._period_ms = settings.timing.ledger_period_ms
        self._transport = transport
        self._api_base = api_base.rstrip("/")
        self._secret_key = _read_secret(settings.gateway.stripe_secret_key_file)
        self._webhook_secret = _read_secret(settings.gateway.stripe_webhook_secret_file)

    @property
    def enabled(self) -> bool:
        return Rail.CARD in self._settings.gateway.rails and bool(self._secret_key) and bool(self._webhook_secret)

    # ------------------------------------------------------------------ top-ups

    async def create_topup(self, account: Account, amount_uusd: int) -> Topup:
        if not self.enabled or self._secret_key is None:
            raise ApiError(ErrorCode.RAIL_DISABLED, "card payments are not enabled on this gateway")
        if amount_uusd % UUSD_PER_CENT or amount_uusd < MIN_TOPUP_UUSD:
            raise ApiError(ErrorCode.INVALID_REQUEST, "card top-ups are whole cents, at least 0.50 USD")
        topup_id = new_topup_id()
        async with self._db.transaction() as tx:
            first = not await tx.scalar("SELECT COUNT(*) FROM topups WHERE account_id=? AND rail=? AND "
                                        "status='credited'", (account.account_id, Rail.CARD.value), 0)
            await insert_topup(tx, topup_id, account.account_id, Rail.CARD, TopupStatus.PENDING, amount_uusd,
                               self._clock())
        try:
            session = await self._create_session(topup_id, amount_uusd, three_d_secure=first)
        except (httpx.HTTPError, ValueError) as exc:
            log.warning("stripe checkout failed: %s", type(exc).__name__, extra={"event": "stripe_error"})
            await self._set_status(topup_id, TopupStatus.FAILED)
            raise ApiError(ErrorCode.INTERNAL, "the card provider is unavailable, try again later") from None
        async with self._db.transaction() as tx:
            await tx.execute("UPDATE topups SET external_ref=?, checkout_url=?, updated_ms=? WHERE topup_id=?",
                             (session["id"], session["url"], self._clock(), topup_id))
        return Topup(topup_id=topup_id, rail=Rail.CARD, status=TopupStatus.PENDING, amount_uusd=amount_uusd,
                     credited_uusd=0, checkout_url=session["url"])

    async def _create_session(self, topup_id: str, amount_uusd: int, *, three_d_secure: bool) -> dict[str, Any]:
        base = self._settings.gateway.public_url.rstrip("/")
        form = {
            "mode": "payment",
            "line_items[0][quantity]": "1",
            "line_items[0][price_data][currency]": "usd",
            "line_items[0][price_data][unit_amount]": str(amount_uusd // UUSD_PER_CENT),
            "line_items[0][price_data][product_data][name]": "Spare phone-time credit",
            "client_reference_id": topup_id,
            "metadata[topup_id]": topup_id,
            "payment_intent_data[metadata][topup_id]": topup_id,
            "customer_creation": "if_required",
            "expires_at": str(self._clock() // 1000 + CHECKOUT_TTL_S),
            "success_url": f"{base}/billing/done?topup={topup_id}",
            "cancel_url": f"{base}/billing",
        }
        if three_d_secure:  # a renter's first card payment: stolen cards rarely pass 3-D Secure
            form["payment_method_options[card][request_three_d_secure]"] = "any"
        headers = {"Authorization": f"Bearer {self._secret_key}", "Idempotency-Key": topup_id}
        async with httpx.AsyncClient(transport=self._transport, timeout=20.0) as client:
            response = await client.post(f"{self._api_base}/v1/checkout/sessions", data=form, headers=headers)
        if response.status_code != 200:
            raise ValueError(f"stripe answered HTTP {response.status_code}")
        body = response.json()
        if not isinstance(body, dict) or not isinstance(body.get("id"), str) or not isinstance(body.get("url"), str):
            raise ValueError("unexpected checkout session shape")
        return body

    async def _set_status(self, topup_id: str, status: TopupStatus) -> None:
        async with self._db.transaction() as tx:
            await tx.execute("UPDATE topups SET status=?, updated_ms=? WHERE topup_id=? AND status='pending'",
                             (status.value, self._clock(), topup_id))

    # ------------------------------------------------------------------ webhook

    async def handle_webhook(self, payload: bytes, signature_header: str | None) -> str:
        """Verify and apply one webhook delivery. Returns what happened (for logs and tests).

        Raises:
            ApiError: RAIL_DISABLED when the rail is off, INVALID_REQUEST for a bad signature or body.
        """
        if not self.enabled or self._webhook_secret is None:
            raise ApiError(ErrorCode.RAIL_DISABLED, "card payments are not enabled on this gateway")
        try:
            verify_stripe_signature(payload, signature_header, self._webhook_secret, now_s=self._clock() // 1000)
        except WebhookSignatureError as exc:
            log.warning("stripe webhook rejected: %s", exc, extra={"event": "stripe_webhook_rejected"})
            raise ApiError(ErrorCode.INVALID_REQUEST, "invalid webhook signature") from None
        try:
            event = json.loads(payload)
            event_id, event_type = str(event["id"]), str(event["type"])
            obj = event["data"]["object"]
        except (ValueError, KeyError, TypeError):
            raise ApiError(ErrorCode.INVALID_REQUEST, "malformed webhook event") from None
        if not isinstance(obj, Mapping):
            raise ApiError(ErrorCode.INVALID_REQUEST, "malformed webhook event")
        return await self._apply_event(event_id, event_type, obj)

    async def _apply_event(self, event_id: str, event_type: str, obj: Mapping[str, Any]) -> str:
        async with self._ledger_lock, self._db.transaction() as tx:
            fresh = await tx.execute("INSERT INTO stripe_events(event_id, type, received_ms) VALUES(?, ?, ?) "
                                     "ON CONFLICT DO NOTHING", (event_id, event_type, self._clock()))
            if not fresh:
                return "duplicate"
            if event_type in (REFUNDED_EVENT, DISPUTED_EVENT):
                return await self._take_back(tx, event_type, obj)
            topup_id = _topup_id(obj)
            row = await tx.one("SELECT * FROM topups WHERE topup_id=? AND rail='card'", (topup_id,)) \
                if topup_id else None
            if row is None:
                return "ignored"
            if event_type in PAID_EVENTS and obj.get("payment_status") == "paid":
                return await self._credit(tx, row, obj)
            if event_type in FAILED_EVENTS:
                await tx.execute("UPDATE topups SET status='failed', updated_ms=? WHERE topup_id=? "
                                 "AND status='pending'", (self._clock(), row["topup_id"]))
                return "failed"
        return "ignored"

    async def _credit(self, tx: Any, row: Any, obj: Mapping[str, Any]) -> str:
        session_id = obj.get("id")
        if row["external_ref"] and session_id != row["external_ref"]:
            log.warning("stripe session does not match the top-up", extra={"event": "stripe_mismatch"})
            return "ignored"
        if str(obj.get("currency", "usd")).lower() != "usd":
            return "ignored"
        cents = obj.get("amount_total")
        if not isinstance(cents, int) or cents <= 0:
            return "ignored"
        amount = cents * UUSD_PER_CENT
        rail_ref = str(obj.get("payment_intent") or session_id or row["topup_id"])
        await self._billing.credit(tx, row["account_id"], Rail.CARD, amount, row["topup_id"], rail_ref)
        await tx.execute("UPDATE topups SET status='credited', credited_uusd=?, updated_ms=? WHERE topup_id=?",
                         (amount, self._clock(), row["topup_id"]))
        await self._claw_back(tx, rail_ref)  # a refund or dispute reported before the payment's credit
        return "credited"

    async def _take_back(self, tx: Tx, event_type: str, obj: Mapping[str, Any]) -> str:
        """``charge.refunded`` (cumulative ``amount_refunded``) or ``charge.dispute.created`` (``amount``)."""
        payment_intent = obj.get("payment_intent")
        cents = obj.get("amount_refunded" if event_type == REFUNDED_EVENT else "amount")
        if not isinstance(payment_intent, str) or not isinstance(cents, int) or cents < 0 \
                or str(obj.get("currency", "usd")).lower() != "usd":
            return "ignored"
        if event_type == REFUNDED_EVENT:
            await refunds.record_refund(tx, payment_intent, cents * UUSD_PER_CENT, self._clock())
        else:
            dispute_id = obj.get("id")
            if not isinstance(dispute_id, str):
                return "ignored"
            await refunds.record_dispute(tx, dispute_id, payment_intent, cents * UUSD_PER_CENT, self._clock())
        await self._claw_back(tx, payment_intent)
        return "refunded" if event_type == REFUNDED_EVENT else "disputed"

    async def _claw_back(self, tx: Tx, payment_intent: str) -> None:
        """Apply what is refunded or disputed on ``payment_intent``; a dispute freezes the paying account."""
        period = max(self._clock(), self._min_open_ms()) // self._period_ms  # never a closed period
        await refunds.claw_back(tx, self._billing, payment_intent, period=period, now_ms=self._clock())
        account_id = await refunds.disputed_payer(tx, payment_intent)
        if account_id is not None and await tx.execute(
                "UPDATE accounts SET frozen=1 WHERE account_id=? AND frozen=0", (account_id,)):
            log.warning("card payment disputed: account frozen", extra={"event": "account_frozen",
                                                                        "account_id": account_id})


def _topup_id(obj: Mapping[str, Any]) -> str | None:
    metadata = obj.get("metadata")
    if isinstance(metadata, Mapping) and isinstance(metadata.get("topup_id"), str):
        return str(metadata["topup_id"])
    ref = obj.get("client_reference_id")
    return ref if isinstance(ref, str) else None
