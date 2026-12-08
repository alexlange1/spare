"""The gamma rail (D3): TAO renters mint gamma (an atomic buy-and-burn) and spend it at the owner's service hotkey.

1. The renter links a hotkey to the account by signing a gateway challenge with it (sr25519):
   ``spare-link:v1:<account_id>:<nonce>:<expires_ms>``.
2. The renter spends gamma at the service hotkey (``SpendGamma``).
3. The gateway polls ``chain.gamma_spent(netuid, service_hotkey, hotkey, block)`` at finalized blocks and
   credits every increase: 1 gamma unit = 0.001 uusd (10^9 units per USD). Fractions of a uusd carry over.
   Each credited delta is one balance entry with payment reference ``<hotkey>:<block>``.

The cumulative spend over all linked hotkeys and the block it was read at go into every period header
(``gamma_spent_cum`` / ``gamma_block``), so validators can compare gamma revenue with the chain.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
from dataclasses import dataclass

from pydantic import Field

from ...chain.adapter import ChainAdapter, ChainError
from ...config import Settings
from ...crypto import sr25519
from ...protocol.common import SS58, WireModel
from ...protocol.ledger import Rail
from ...protocol.renter import ErrorCode, Topup
from ..auth import Account
from ..billing import Billing
from ..db import Database
from ..errors import ApiError
from ..util import Clock

log = logging.getLogger(__name__)

UNITS_PER_UUSD = 1_000  # 10^9 gamma units per USD, 10^6 uusd per USD
CHALLENGE_TTL_MS = 10 * 60_000
CHALLENGE_PREFIX = "spare-link:v1"
META_SPENT_CUM = "gamma_spent_cum"
META_SPENT_BLOCK = "gamma_block"


class GammaChallenge(WireModel):
    """``POST /v1/rails/gamma/challenge``: sign ``challenge`` (UTF-8 bytes) with the hotkey to link."""

    challenge: str
    expires_ms: int


class GammaLinkRequest(WireModel):
    hotkey: SS58
    challenge: str = Field(max_length=200)
    signature: str = Field(pattern=r"^[0-9a-f]{128}$", description="sr25519 signature over the challenge, hex")


class GammaLink(WireModel):
    hotkey: SS58
    linked_ms: int
    service_hotkey: SS58
    netuid: int


@dataclass(frozen=True)
class _Pending:
    account_id: str
    expires_ms: int


class GammaRail:
    """Hotkey linking and the gamma-spend poller."""

    rail = Rail.GAMMA

    def __init__(self, settings: Settings, db: Database, billing: Billing, chain: ChainAdapter, clock: Clock,
                 *, service_hotkey: str | None, poll_interval_s: float = 6.0) -> None:
        self._settings = settings
        self._db = db
        self._billing = billing
        self._chain = chain
        self._clock = clock
        self._service_hotkey = service_hotkey
        self._poll_interval_s = poll_interval_s
        self._pending: dict[str, _Pending] = {}

    @property
    def enabled(self) -> bool:
        return Rail.GAMMA in self._settings.gateway.rails and self._service_hotkey is not None

    def _require_enabled(self) -> str:
        if not self.enabled or self._service_hotkey is None:
            raise ApiError(ErrorCode.RAIL_DISABLED, "the gamma rail is not enabled on this gateway")
        return self._service_hotkey

    async def create_topup(self, account: Account, amount_uusd: int) -> Topup:
        """Gamma needs no top-up request: link a hotkey, then spend gamma at the service hotkey."""
        service = self._require_enabled()
        raise ApiError(ErrorCode.INVALID_REQUEST,
                       f"gamma credits arrive automatically: link a hotkey (POST /v1/rails/gamma/challenge, then "
                       f"/v1/rails/gamma/link) and spend gamma at service hotkey {service} on netuid "
                       f"{self._settings.netuid}")

    # ------------------------------------------------------------------ linking

    def challenge(self, account: Account) -> GammaChallenge:
        """A single-use challenge for ``account`` (valid 10 minutes)."""
        self._require_enabled()
        now = self._clock()
        self._pending = {k: v for k, v in self._pending.items() if v.expires_ms > now}
        expires = now + CHALLENGE_TTL_MS
        text = f"{CHALLENGE_PREFIX}:{account.account_id}:{secrets.token_hex(16)}:{expires}"
        self._pending[text] = _Pending(account.account_id, expires)
        return GammaChallenge(challenge=text, expires_ms=expires)

    async def link(self, account: Account, request: GammaLinkRequest) -> GammaLink:
        """Link ``request.hotkey`` to ``account`` after checking its signature over the challenge.

        Raises:
            ApiError: INVALID_REQUEST (unknown/expired challenge), UNAUTHORIZED (bad signature), FORBIDDEN
                (hotkey linked to another account).
        """
        service = self._require_enabled()
        pending = self._pending.get(request.challenge)
        if pending is None or pending.account_id != account.account_id or pending.expires_ms <= self._clock():
            raise ApiError(ErrorCode.INVALID_REQUEST, "unknown or expired challenge")
        if not sr25519.verify(request.hotkey, request.challenge.encode("utf-8"), request.signature):
            raise ApiError(ErrorCode.UNAUTHORIZED, "the signature does not verify for this hotkey")
        self._pending.pop(request.challenge, None)
        now = self._clock()
        async with self._db.transaction() as tx:
            owner = await tx.scalar("SELECT account_id FROM gamma_links WHERE hotkey=?", (request.hotkey,))
            if owner is not None and owner != account.account_id:
                raise ApiError(ErrorCode.FORBIDDEN, "this hotkey is linked to another account")
            if owner is None:
                await tx.execute("INSERT INTO gamma_links(hotkey, account_id, linked_ms) VALUES(?, ?, ?)",
                                 (request.hotkey, account.account_id, now))
            linked_ms = await tx.scalar("SELECT linked_ms FROM gamma_links WHERE hotkey=?", (request.hotkey,))
        log.info("gamma hotkey linked", extra={"event": "gamma_linked", "account_id": account.account_id,
                                               "hotkey": request.hotkey})
        return GammaLink(hotkey=request.hotkey, linked_ms=int(linked_ms), service_hotkey=service,
                         netuid=self._settings.netuid)

    # ------------------------------------------------------------------ crediting

    async def poll_once(self) -> int:
        """Read ``gamma_spent`` for every linked hotkey at the finalized head and credit increases.

        Returns the number of credits written. Raises :class:`ChainError` on chain failures (nothing is written
        for a hotkey whose read failed).
        """
        service = self._service_hotkey
        if not self.enabled or service is None:
            return 0
        block = await self._chain.finalized_block()
        async with self._db.read() as tx:
            links = await tx.all("SELECT hotkey, account_id, spent_units FROM gamma_links ORDER BY hotkey")
        credits = 0
        total = 0
        for link in links:
            spent = await self._chain.gamma_spent(self._settings.netuid, service, link["hotkey"], block)
            total += max(spent, int(link["spent_units"]))
            if await self._apply(link["hotkey"], link["account_id"], int(link["spent_units"]), spent, block):
                credits += 1
        async with self._db.transaction() as tx:
            await tx.set_meta(META_SPENT_CUM, str(total))
            await tx.set_meta(META_SPENT_BLOCK, str(block))
        return credits

    async def _apply(self, hotkey: str, account_id: str, before: int, spent: int, block: int) -> bool:
        if spent < before:
            log.warning("gamma_spent went down; ignoring", extra={"event": "gamma_regressed", "hotkey": hotkey})
            return False
        if spent == before:
            return False
        uusd = spent // UNITS_PER_UUSD - before // UNITS_PER_UUSD
        async with self._db.transaction() as tx:
            changed = await tx.execute(
                "UPDATE gamma_links SET spent_units=?, spent_block=? WHERE hotkey=? AND spent_units=?",
                (spent, block, hotkey, before))
            if changed != 1:
                return False
            if uusd > 0:
                await self._billing.credit(tx, account_id, Rail.GAMMA, uusd, f"gamma:{hotkey}:{block}",
                                           f"{hotkey}:{block}")
        return uusd > 0

    async def run(self) -> None:
        """Poll forever (chain failures are logged and retried next round)."""
        while True:
            try:
                await self.poll_once()
            except ChainError as exc:
                log.warning("gamma poll failed: %s", type(exc).__name__, extra={"event": "gamma_poll_failed"})
            await asyncio.sleep(self._poll_interval_s)
