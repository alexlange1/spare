"""Card refunds and disputes (ARCHITECTURE §7 "Billing"): what a refunded or disputed card payment takes back.

Stripe reports what went back to a renter: ``charge.refunded`` carries the charge's cumulative ``amount_refunded``
and ``charge.dispute.created`` a disputed amount. Per payment intent the gateway keeps the refunded amount, the
disputed amounts (once per dispute) and what it has applied, so replayed and out-of-order events take back each
micro-dollar once, never more than the payment credited (a refund reported before its credit is applied when the
credit arrives).

Refunds follow the money. Which card payment paid for which lease follows from the account's card balance entries
in the order they were written (:func:`fifo_funding`): every lease charge is paid from the oldest payments' unspent
money first, a charge that nothing covers yet is paid by the next payments, and a refund takes its own payment's
unspent money. A new amount refunded or disputed on a payment is taken:

1. from that payment's unspent money first (also money that open leases hold in reservations), as a ``refund``
   balance entry;
2. the rest from the card leases that payment paid for, most recent first, each by at most the part of its charge
   the payment paid, as negative adjustment leaves recorded in the open ledger period (each lease at most down to
   zero). What a payment's refunds took back from each lease is kept (``card_refund_leases``), so a payment refunded
   in several steps never takes more from a lease than the part it paid. Validators charge those refunds to the
   miners who served the leases. Buybacks burn gross lease revenue, so a refund never lowers one: it comes out of the
   owner's margin.

What neither covers is logged. A dispute freezes the account, so it never pays again: when one of its card leases
that was open at the dispute ends, the part of its charge that no undisputed payment covers (the part the card
balance no longer covers) was paid with the disputed money, and :func:`take_back_unpaid` takes it back from that
lease by the same rule (an adjustment leaf, at most the lease's amount). Callers hold the ledger lock, so no
adjustment lands in a period that is closing.
"""

from __future__ import annotations

import logging
from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field

from ..ledger.leaves import build_adjustment_leaf
from ..protocol.ledger import LedgerLeaf, Rail
from .billing import Billing
from .db import Tx

log = logging.getLogger(__name__)


@dataclass
class CardFunding:
    """What an account's card payments paid for (:func:`fifo_funding`)."""

    unspent: dict[str, int] = field(default_factory=dict)  # payment intent -> its money not spent or refunded yet
    leases: dict[str, dict[str, int]] = field(default_factory=lambda: defaultdict(dict))  # payment -> lease -> uusd


def fifo_funding(entries: Iterable[tuple[str, int, str, str]]) -> CardFunding:
    """Attribute an account's card balance entries ``(kind, amount_uusd, ref, rail_ref)``, in the order they were
    written, to the payments behind them. A ``credit`` is a payment (``rail_ref``: its payment intent); a ``charge``
    (``ref``: its lease, a negative amount) is paid from the oldest payments' unspent money first, and what nothing
    covers waits for the next payments, oldest charge first; a ``refund`` (``rail_ref``: the payment it returns) takes
    that payment's unspent money."""
    funding = CardFunding()
    queue: deque[str] = deque()  # payments that may have unspent money, oldest first (spent ones leave at the front)
    queued: set[str] = set()
    unpaid: deque[tuple[str, int]] = deque()  # charges no payment covered yet, oldest first

    def pay(payment: str, lease_id: str, need: int) -> int:
        """Pay up to ``need`` of a lease's charge from ``payment``; returns what is left to pay."""
        take = min(need, funding.unspent[payment])
        if take:
            funding.unspent[payment] -= take
            paid = funding.leases[payment]
            paid[lease_id] = paid.get(lease_id, 0) + take
        return need - take

    for kind, amount, ref, rail_ref in entries:
        if kind == "credit":
            funding.unspent[rail_ref] = funding.unspent.get(rail_ref, 0) + amount
            while unpaid and funding.unspent[rail_ref]:  # charges wait only while every payment is spent
                lease_id, need = unpaid.popleft()
                if need := pay(rail_ref, lease_id, need):
                    unpaid.appendleft((lease_id, need))
            if funding.unspent[rail_ref] and rail_ref not in queued:
                queue.append(rail_ref)
                queued.add(rail_ref)
        elif kind == "charge":
            need = -amount
            while need and queue:
                need = pay(queue[0], ref, need)
                if not funding.unspent[queue[0]]:
                    queued.discard(queue.popleft())
            if need:
                unpaid.append((ref, need))
        elif kind == "refund":
            funding.unspent[rail_ref] = max(0, funding.unspent.get(rail_ref, 0) + amount)
    return funding


async def card_funding(tx: Tx, account_id: str) -> CardFunding:
    """:func:`fifo_funding` of the account's card balance entries."""
    rows = await tx.all("SELECT kind, amount_uusd, ref, rail_ref FROM balance_entries WHERE account_id=? AND rail=? "
                        "ORDER BY id", (account_id, Rail.CARD.value))
    return fifo_funding((str(r[0]), int(r[1]), str(r[2]), str(r[3])) for r in rows)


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
    """Take back what is refunded or disputed on ``payment_intent`` and not applied yet (see the module docstring):
    the payment's unspent money, then the leases it paid for; adjustments are recorded in ledger period ``period``."""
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
    funding = await card_funding(tx, account_id)
    balance = (await billing.funds(tx, account_id))[Rail.CARD].balance_uusd
    debit = min(delta, funding.unspent.get(payment_intent, 0), max(0, balance))
    if debit:
        await billing.refund(tx, account_id, Rail.CARD, debit, f"refund:{payment_intent}:{target}", payment_intent)
    adjusted = await _adjust_funded(tx, payment_intent, funding.leases.get(payment_intent, {}), delta - debit,
                                    period)
    await tx.execute("UPDATE card_refunds SET applied_uusd=?, updated_ms=? WHERE payment_intent=?",
                     (target, now_ms, payment_intent))
    extra = {"event": "card_clawback", "account_id": account_id, "amount_uusd": delta, "balance_uusd": debit,
             "leases_uusd": adjusted}
    if delta - debit - adjusted:
        log.warning("card refund larger than the unspent balance and the lease revenue it can take back",
                    extra={**extra, "reason": f"{delta - debit - adjusted} uusd not taken back"})
    else:
        log.info("card refund taken back", extra=extra)


async def take_back_unpaid(tx: Tx, billing: Billing, account_id: str, leaf: LedgerLeaf) -> int:
    """Take back from a card lease of a frozen (disputed) account, which ended and was charged ``leaf.amount_uusd``
    in this transaction, the part of the charge that the account's card balance does not cover: an adjustment leaf
    in the lease leaf's period. That is the part no undisputed payment paid for (:func:`fifo_funding` leaves it
    unpaid): the disputed money its reservation held went back with the dispute. Returns that part (0 for an
    account that is not frozen or whose balance covers it)."""
    if not await tx.scalar("SELECT frozen FROM accounts WHERE account_id=?", (account_id,), 0):
        return 0
    balance = (await billing.funds(tx, account_id))[Rail.CARD].balance_uusd  # the charge included
    unpaid = min(leaf.amount_uusd, max(0, -balance))
    taken = await _adjust(tx, leaf, unpaid, leaf.period) if unpaid > 0 else 0
    if taken:
        log.warning("card lease of a disputed account ended: the unpaid charge is taken back", extra={
            "event": "card_clawback", "account_id": account_id, "lease_id": leaf.lease_id, "amount_uusd": taken})
    return taken


async def _adjust_funded(tx: Tx, payment_intent: str, funded: dict[str, int], amount_uusd: int, period: int) -> int:
    """Refund up to ``amount_uusd`` of the card leases ``payment_intent`` paid for (``funded``: lease -> the part of
    its charge the payment paid, oldest charge first), most recent first, each by at most what earlier refunds of the
    payment left of its part. Returns the total."""
    taken = {str(r[0]): int(r[1]) for r in await tx.all(
        "SELECT lease_id, taken_uusd FROM card_refund_leases WHERE payment_intent=?", (payment_intent,))}
    left = amount_uusd
    for lease_id, part in reversed(funded.items()):
        if left <= 0:
            break
        leaf_json = await tx.leaf(lease_id)
        room = min(left, part - taken.get(lease_id, 0))
        if leaf_json is None or room <= 0:
            continue
        took = await _adjust(tx, LedgerLeaf.model_validate_json(leaf_json), room, period)
        if took:
            await tx.execute(
                "INSERT INTO card_refund_leases(payment_intent, lease_id, taken_uusd) VALUES(?, ?, ?) "
                "ON CONFLICT(payment_intent, lease_id) DO UPDATE SET taken_uusd = taken_uusd + excluded.taken_uusd",
                (payment_intent, lease_id, took))
            left -= took
    return amount_uusd - left


async def _adjust(tx: Tx, leaf: LedgerLeaf, amount_uusd: int, period: int) -> int:
    """Refund up to ``amount_uusd`` of the lease leaf ``leaf`` as an adjustment leaf in ``period``, never more than
    its earlier adjustments left of it. Returns the amount refunded."""
    earlier = [LedgerLeaf.model_validate_json(r[0]) for r in await tx.all(
        "SELECT leaf_json FROM leaves WHERE lease_id=? AND adj_seq > 0", (leaf.lease_id,))]
    already = sum(adj.amount_uusd for adj in earlier)
    take = min(amount_uusd, leaf.amount_uusd + already)
    if take <= 0:
        return 0
    seq = max((adj.adj_seq for adj in earlier), default=0) + 1
    adjustment = build_adjustment_leaf(leaf, period=period, adj_seq=seq, amount_uusd=-take,
                                       already_adjusted_uusd=already)
    await tx.insert_leaf(leaf.lease_id, seq, period, adjustment.model_dump_json(), 0)
    return take
