"""The :class:`PaymentRail` interface and the top-up records every rail shares."""

from __future__ import annotations

import secrets
from typing import Protocol, runtime_checkable

from ...protocol.ledger import Rail
from ...protocol.renter import Topup, TopupStatus
from ..auth import Account
from ..db import Tx


@runtime_checkable
class PaymentRail(Protocol):
    """One way renters pay (D3). ``create_topup`` raises ``ApiError(RAIL_DISABLED)`` when the rail is off."""

    rail: Rail

    @property
    def enabled(self) -> bool: ...

    async def create_topup(self, account: Account, amount_uusd: int) -> Topup: ...


def new_topup_id() -> str:
    return "tu_" + secrets.token_hex(8)


async def insert_topup(tx: Tx, topup_id: str, account_id: str, rail: Rail, status: TopupStatus, amount_uusd: int,
                       now_ms: int, *, credited_uusd: int = 0, external_ref: str | None = None,
                       checkout_url: str | None = None) -> None:
    await tx.execute(
        "INSERT INTO topups(topup_id, account_id, rail, status, amount_uusd, credited_uusd, external_ref, "
        "checkout_url, created_ms, updated_ms) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (topup_id, account_id, rail.value, status.value, amount_uusd, credited_uusd, external_ref, checkout_url,
         now_ms, now_ms))


async def load_topup(tx: Tx, topup_id: str) -> Topup | None:
    row = await tx.one("SELECT * FROM topups WHERE topup_id=?", (topup_id,))
    if row is None:
        return None
    return Topup(topup_id=row["topup_id"], rail=Rail(row["rail"]), status=TopupStatus(row["status"]),
                 amount_uusd=row["amount_uusd"], credited_uusd=row["credited_uusd"], checkout_url=row["checkout_url"])
