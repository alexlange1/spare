"""Prepaid renter balances in integer micro-USD (ARCHITECTURE §7 "Billing").

* ``balance_entries`` is append-only: ``credit`` entries (top-ups, gamma spends), ``charge`` entries (lease
  costs, negative) and ``refund`` entries (card payments returned to the renter, negative; see
  :mod:`spare.gateway.refunds`). Each entry carries the rail that funded it and a natural key ``(kind, ref)`` so
  replays are no-ops.
* A lease reserves ``max_minutes x price`` at start and each extension reserves its minutes; at the end the
  reservation is released and the real cost is charged in the same transaction.
* Every lease is paid from ONE rail (its leaf names one rail): the first of gamma, card, fake whose available
  balance covers the reservation.
* Limits from :class:`~spare.config.Economics`: ``daily_spend_cap_uusd`` (charges since UTC midnight plus open
  reservations) and ``max_concurrent_leases``.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass

from ..config import Economics
from ..protocol.ledger import Rail
from ..protocol.renter import Balance, ErrorCode
from .db import Database, Tx
from .errors import ApiError
from .util import DAY_MS, Clock

log = logging.getLogger(__name__)

RAIL_ORDER: tuple[Rail, ...] = (Rail.GAMMA, Rail.CARD, Rail.FAKE)
OPEN_STATUSES = ("provisioning", "active")


@dataclass(frozen=True)
class Funding:
    """The rail a lease is paid from and the payment reference behind it (private)."""

    rail: Rail
    rail_ref: str


@dataclass(frozen=True)
class RailFunds:
    balance_uusd: int
    reserved_uusd: int

    @property
    def available_uusd(self) -> int:
        return self.balance_uusd - self.reserved_uusd


class Billing:
    """Balance queries and the money steps of a lease (always inside the caller's transaction)."""

    def __init__(self, db: Database, economics: Economics, clock: Clock, enabled_rails: Sequence[Rail]) -> None:
        self._db = db
        self._economics = economics
        self._clock = clock
        self._rails = tuple(r for r in RAIL_ORDER if r in set(enabled_rails))

    @property
    def daily_cap_uusd(self) -> int:
        return self._economics.daily_spend_cap_uusd

    # ------------------------------------------------------------------ queries

    async def balance(self, account_id: str) -> Balance:
        async with self._db.read() as tx:
            funds = await self.funds(tx, account_id)
        balance = sum(f.balance_uusd for f in funds.values())
        reserved = sum(f.reserved_uusd for f in funds.values())
        return Balance(balance_uusd=balance, reserved_uusd=reserved, available_uusd=balance - reserved,
                       daily_spend_cap_uusd=self.daily_cap_uusd)

    async def funds(self, tx: Tx, account_id: str) -> dict[Rail, RailFunds]:
        """Balance and open reservations per rail."""
        balances = {row[0]: row[1] for row in await tx.all(
            "SELECT rail, COALESCE(SUM(amount_uusd), 0) FROM balance_entries WHERE account_id=? GROUP BY rail",
            (account_id,))}
        reserved = {row[0]: row[1] for row in await tx.all(
            "SELECT rail, COALESCE(SUM(amount_uusd), 0) FROM reservations WHERE account_id=? AND released_ms IS NULL "
            "GROUP BY rail", (account_id,))}
        return {rail: RailFunds(int(balances.get(rail.value, 0)), int(reserved.get(rail.value, 0))) for rail in Rail}

    async def spent_today(self, tx: Tx, account_id: str) -> int:
        """Charges since UTC midnight plus every open reservation."""
        now = self._clock()
        day_start = now - now % DAY_MS
        charged = await tx.scalar(
            "SELECT COALESCE(SUM(-amount_uusd), 0) FROM balance_entries WHERE account_id=? AND kind='charge' "
            "AND created_ms >= ?", (account_id, day_start), 0)
        reserved = await tx.scalar(
            "SELECT COALESCE(SUM(amount_uusd), 0) FROM reservations WHERE account_id=? AND released_ms IS NULL",
            (account_id,), 0)
        return int(charged) + int(reserved)

    async def covering_rail(self, tx: Tx, account_id: str, amount_uusd: int) -> Rail | None:
        """The first enabled rail whose available balance covers ``amount_uusd``."""
        funds = await self.funds(tx, account_id)
        for rail in self._rails:
            if funds[rail].available_uusd >= amount_uusd:
                return rail
        return None

    @staticmethod
    async def has_paid(tx: Tx, account_id: str, *, credited_before_ms: int) -> bool:
        """Whether the account has paid before: a charged lease, or a credit (top-up or gamma spend) written before
        ``credited_before_ms``."""
        return await tx.scalar(
            "SELECT 1 FROM balance_entries WHERE account_id=? AND (kind='charge' OR (kind='credit' "
            "AND created_ms < ?)) LIMIT 1", (account_id, credited_before_ms)) is not None

    # ------------------------------------------------------------------ money steps

    async def credit(self, tx: Tx, account_id: str, rail: Rail, amount_uusd: int, ref: str, rail_ref: str) -> bool:
        """Append a credit once per ``ref``. Returns False if it was already credited."""
        if amount_uusd <= 0:
            raise ValueError("credits must be positive")
        added = await tx.execute(
            "INSERT INTO balance_entries(account_id, rail, kind, amount_uusd, ref, rail_ref, created_ms) "
            "VALUES(?, ?, 'credit', ?, ?, ?, ?) ON CONFLICT(kind, ref) DO NOTHING",
            (account_id, rail.value, amount_uusd, ref, rail_ref, self._clock())) > 0
        if added:
            log.info("balance credited", extra={"event": "credit", "account_id": account_id, "rail": rail.value,
                                                "amount_uusd": amount_uusd})
        return added

    async def refund(self, tx: Tx, account_id: str, rail: Rail, amount_uusd: int, ref: str, rail_ref: str) -> bool:
        """Take ``amount_uusd`` that went back to the renter off its balance, once per ``ref``. Returns False if it
        was already taken."""
        if amount_uusd <= 0:
            raise ValueError("refunds must be positive")
        return await tx.execute(
            "INSERT INTO balance_entries(account_id, rail, kind, amount_uusd, ref, rail_ref, created_ms) "
            "VALUES(?, ?, 'refund', ?, ?, ?, ?) ON CONFLICT(kind, ref) DO NOTHING",
            (account_id, rail.value, -amount_uusd, ref, rail_ref, self._clock())) > 0

    async def reserve(self, tx: Tx, account_id: str, lease_id: str, amount_uusd: int) -> Funding:
        """Check the caps and reserve ``amount_uusd`` for a new lease on one rail.

        Raises:
            ApiError: RATE_LIMITED (too many open leases or the daily cap) or INSUFFICIENT_FUNDS.
        """
        open_leases = await tx.scalar(
            "SELECT COUNT(*) FROM leases WHERE account_id=? AND status IN ('provisioning', 'active')",
            (account_id,), 0)
        if open_leases >= self._economics.max_concurrent_leases:
            raise ApiError(ErrorCode.RATE_LIMITED,
                           f"at most {self._economics.max_concurrent_leases} leases may be open at once")
        await self._check_daily_cap(tx, account_id, amount_uusd)
        rail = await self.covering_rail(tx, account_id, amount_uusd)
        if rail is None:
            raise ApiError(ErrorCode.INSUFFICIENT_FUNDS,
                           f"the reservation of {amount_uusd} uusd is not covered by the balance of one payment rail")
        rail_ref = await self._latest_rail_ref(tx, account_id, rail)
        await tx.execute(
            "INSERT INTO reservations(lease_id, account_id, rail, amount_uusd, created_ms) VALUES(?, ?, ?, ?, ?)",
            (lease_id, account_id, rail.value, amount_uusd, self._clock()))
        return Funding(rail=rail, rail_ref=rail_ref)

    async def extend(self, tx: Tx, account_id: str, lease_id: str, rail: Rail, extra_uusd: int) -> None:
        """Grow an open reservation by ``extra_uusd`` (same rail, same caps)."""
        await self._check_daily_cap(tx, account_id, extra_uusd)
        funds = (await self.funds(tx, account_id))[rail]
        if funds.available_uusd < extra_uusd:
            raise ApiError(ErrorCode.INSUFFICIENT_FUNDS,
                           f"the extension needs {extra_uusd} uusd on the {rail.value} rail")
        changed = await tx.execute(
            "UPDATE reservations SET amount_uusd = amount_uusd + ? WHERE lease_id=? AND released_ms IS NULL",
            (extra_uusd, lease_id))
        if changed != 1:
            raise ApiError(ErrorCode.LEASE_NOT_ACTIVE, "the lease has no open reservation")

    async def settle(self, tx: Tx, lease_id: str, cost_uusd: int) -> None:
        """Release the lease's reservation and charge ``cost_uusd`` on its rail (idempotent)."""
        row = await tx.one("SELECT account_id, rail FROM reservations WHERE lease_id=?", (lease_id,))
        if row is None:
            return
        await tx.execute("UPDATE reservations SET released_ms=? WHERE lease_id=? AND released_ms IS NULL",
                         (self._clock(), lease_id))
        if cost_uusd > 0:
            await tx.execute(
                "INSERT INTO balance_entries(account_id, rail, kind, amount_uusd, ref, rail_ref, created_ms) "
                "VALUES(?, ?, 'charge', ?, ?, ?, ?) ON CONFLICT(kind, ref) DO NOTHING",
                (row["account_id"], row["rail"], -cost_uusd, lease_id, lease_id, self._clock()))

    async def _check_daily_cap(self, tx: Tx, account_id: str, amount_uusd: int) -> None:
        if await self.spent_today(tx, account_id) + amount_uusd > self.daily_cap_uusd:
            raise ApiError(ErrorCode.RATE_LIMITED,
                           f"this would exceed the daily spend cap of {self.daily_cap_uusd} uusd")

    async def _latest_rail_ref(self, tx: Tx, account_id: str, rail: Rail) -> str:
        ref = await tx.scalar(
            "SELECT rail_ref FROM balance_entries WHERE account_id=? AND rail=? AND kind='credit' "
            "ORDER BY id DESC LIMIT 1", (account_id, rail.value))
        return str(ref) if ref is not None else account_id
