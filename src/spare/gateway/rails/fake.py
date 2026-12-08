"""The fake rail: instant credits for dev and demo networks only (refused everywhere else)."""

from __future__ import annotations

import logging

from ...config import Settings
from ...protocol.ledger import Rail
from ...protocol.renter import ErrorCode, Topup, TopupStatus
from ..auth import Account
from ..billing import Billing
from ..db import Database
from ..errors import ApiError
from ..util import Clock
from .base import insert_topup, new_topup_id

log = logging.getLogger(__name__)


class FakeRail:
    """Credits the requested amount at once, up to ``GatewayConfig.fake_topup_max_uusd`` per top-up."""

    rail = Rail.FAKE

    def __init__(self, settings: Settings, db: Database, billing: Billing, clock: Clock) -> None:
        self._settings = settings
        self._db = db
        self._billing = billing
        self._clock = clock

    @property
    def enabled(self) -> bool:
        """Only on mock/local networks and only when configured (``Settings`` also refuses it elsewhere)."""
        return self._settings.is_dev_network and Rail.FAKE in self._settings.gateway.rails

    async def create_topup(self, account: Account, amount_uusd: int) -> Topup:
        if not self.enabled:
            raise ApiError(ErrorCode.RAIL_DISABLED, "the fake rail exists only on dev networks")
        cap = self._settings.gateway.fake_topup_max_uusd
        if amount_uusd > cap:
            raise ApiError(ErrorCode.INVALID_REQUEST, f"a fake top-up is at most {cap} uusd")
        topup_id = new_topup_id()
        async with self._db.transaction() as tx:
            await insert_topup(tx, topup_id, account.account_id, Rail.FAKE, TopupStatus.CREDITED, amount_uusd,
                               self._clock(), credited_uusd=amount_uusd)
            await self._billing.credit(tx, account.account_id, Rail.FAKE, amount_uusd, topup_id, topup_id)
        return Topup(topup_id=topup_id, rail=Rail.FAKE, status=TopupStatus.CREDITED, amount_uusd=amount_uusd,
                     credited_uusd=amount_uusd)
