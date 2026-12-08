"""Card refunds and disputes (ARCHITECTURE §7 "Billing"): what a refunded or disputed card payment takes back.

Stripe reports what went back to a renter: ``charge.refunded`` carries the charge's cumulative ``amount_refunded``
and ``charge.dispute.created`` a disputed amount. Per payment intent the gateway keeps the refunded amount, the
disputed amounts (once per dispute) and what it has applied, so replayed and out-of-order events take back each
micro-dollar once, never more than the payment credited (a refund reported before its credit is applied when the
credit arrives). A new amount is taken:

1. from the renter's card balance first (credit not spent on finished leases), as a ``refund`` balance entry;
2. the rest from the renter's card lease leaves, most recent first, as negative adjustment leaves recorded in the
   open ledger period (each lease at most down to zero). Validators charge those refunds to the miners who served
   the leases. Buybacks burn gross lease revenue, so a refund never lowers one: it comes out of the owner's margin.

What neither covers (money reserved by a lease that is still open) is logged. Callers hold the ledger lock, so no
adjustment lands in a period that is closing.
"""

from __future__ import annotations

import logging

from ..ledger.leaves import build_adjustment_leaf
from ..protocol.ledger import LedgerLeaf, Rail
from .billing import Billing
from .db import Tx

log = logging.getLogger(__name__)


async def record_refund(tx: Tx, payment_intent: str, refunded_uusd: int, now_ms: int) -> None:
    """Remember a charge's cumulative refunded amount (the largest one reported wins)."""
    await tx.execute(
        "INSERT INTO card_refunds(payment_intent, refunded_uusd, updated_ms) VALUES(?, ?, ?) "
        "ON CONFLICT(payment_intent) DO UPDATE SET refunded_uusd=MAX(refunded_uusd, excluded.refunded_uusd), "
        "updated_ms=excluded.updated_ms", (payment_intent, refunded_uusd, now_ms))


async def record_dispute(tx: Tx, dispute_id: str, payment_intent: str, amount_uusd: int, now_ms: int) -> None:
    """Add a dispute's amount to its payment intent (once per dispute)."""
    if await tx.execute("INSERT INTO card_disputes(dispute_id, payment_intent, amount_uusd) VALUES(?, ?, ?) "
                        "ON CONFLICT DO NOTHING", (dispute_id, payment_intent, amount_uusd)) == 0:
        return
    await tx.execute(
        "INSERT INTO card_refunds(payment_intent, disputed_uusd, updated_ms) VALUES(?, ?, ?) "
        "ON CONFLICT(payment_intent) DO UPDATE SET disputed_uusd=disputed_uusd + excluded.disputed_uusd, "
        "updated_ms=excluded.updated_ms", (payment_intent, amount_uusd, now_ms))


async def payer(tx: Tx, payment_intent: str) -> tuple[str, int] | None:
    """``(account_id, credited uusd)`` of the card top-up paid by ``payment_intent``, or None before its credit."""
    row = await tx.one("SELECT account_id, SUM(amount_uusd) FROM balance_entries WHERE kind='credit' AND rail=? "
                       "AND rail_ref=? GROUP BY account_id", (Rail.CARD.value, payment_intent))
    return None if row is None else (str(row[0]), int(row[1]))


async def disputed_payer(tx: Tx, payment_intent: str) -> str | None:
    """The account that paid with ``payment_intent`` if the payment is disputed (it is to be frozen)."""
    disputed = await tx.scalar("SELECT disputed_uusd FROM card_refunds WHERE payment_intent=?", (payment_intent,), 0)
    paid = await payer(tx, payment_intent) if disputed else None
    return None if paid is None else paid[0]


async def claw_back(tx: Tx, billing: Billing, payment_intent: str, *, period: int, now_ms: int) -> None:
    """Take back what is refunded or disputed on ``payment_intent`` and not applied yet (see the module docstring);
    adjustments are recorded in ledger period ``period``."""
    row = await tx.one("SELECT refunded_uusd, disputed_uusd, applied_uusd FROM card_refunds WHERE payment_intent=?",
                       (payment_intent,))
    paid = await payer(tx, payment_intent)
    if row is None or paid is None:
        return
    account_id, credited = paid
    target = min(credited, int(row["refunded_uusd"]) + int(row["disputed_uusd"]))
    delta = target - int(row["applied_uusd"])
    if delta <= 0:
        return
    balance = (await billing.funds(tx, account_id))[Rail.CARD].balance_uusd
    debit = min(delta, max(0, balance))
    if debit:
        await billing.refund(tx, account_id, Rail.CARD, debit, f"refund:{payment_intent}:{target}", payment_intent)
    adjusted = await _adjust_leases(tx, account_id, delta - debit, period)
    await tx.execute("UPDATE card_refunds SET applied_uusd=?, updated_ms=? WHERE payment_intent=?",
                     (target, now_ms, payment_intent))
    extra = {"event": "card_clawback", "account_id": account_id, "amount_uusd": delta, "balance_uusd": debit,
             "leases_uusd": adjusted}
    if delta - debit - adjusted:
        log.warning("card refund larger than the unspent balance and the lease revenue it can take back",
                    extra={**extra, "reason": f"{delta - debit - adjusted} uusd not taken back"})
    else:
        log.info("card refund taken back", extra=extra)


async def _adjust_leases(tx: Tx, account_id: str, amount_uusd: int, period: int) -> int:
    """Refund up to ``amount_uusd`` of the account's card lease leaves, most recent first. Returns the total."""
    left = amount_uusd
    if left <= 0:
        return 0
    rows = await tx.all(
        "SELECT l.leaf_json FROM leaves l JOIN leases s ON s.lease_id = l.lease_id WHERE s.account_id=? "
        "AND s.rail=? AND l.adj_seq=0 ORDER BY s.ended_ms DESC, l.lease_id DESC", (account_id, Rail.CARD.value))
    for row in rows:
        leaf = LedgerLeaf.model_validate_json(row[0])
        earlier = [LedgerLeaf.model_validate_json(r[0]) for r in await tx.all(
            "SELECT leaf_json FROM leaves WHERE lease_id=? AND adj_seq > 0", (leaf.lease_id,))]
        already = sum(adj.amount_uusd for adj in earlier)
        take = min(left, leaf.amount_uusd + already)
        if take <= 0:
            continue
        seq = max((adj.adj_seq for adj in earlier), default=0) + 1
        adjustment = build_adjustment_leaf(leaf, period=period, adj_seq=seq, amount_uusd=-take,
                                           already_adjusted_uusd=already)
        await tx.insert_leaf(leaf.lease_id, seq, period, adjustment.model_dump_json(), 0)
        left -= take
        if not left:
            break
    return amount_uusd - left
