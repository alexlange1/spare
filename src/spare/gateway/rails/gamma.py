"""The gamma rail (D3): TAO renters mint gamma (an atomic buy-and-burn) and spend it at the owner's service hotkey.

1. The renter links a hotkey to the account by signing a gateway challenge with it (sr25519):
   ``spare-link:v1:<account_id>:<nonce>:<expires_ms>`` (wire models and the message builder in
   :mod:`spare.protocol.renter`). An account has at most :data:`MAX_CHALLENGES_PER_ACCOUNT` open challenges and
   ``GatewayConfig.gamma_max_links_per_account`` linked hotkeys.
2. The renter spends gamma at the service hotkey (``SpendGamma``).
3. The gateway reads every spender's cumulative spend at the service hotkey with one ``chain.gamma_spends`` at the
   finalized head (one chain read per poll, however many hotkeys are linked) and credits every increase of a linked
   hotkey: 1 gamma unit = 0.001 uusd (10^9 units per USD). Fractions of a uusd carry over. Each credited delta is
   one balance entry with payment reference ``<hotkey>:<block>``. A poll reads the link rows of the spenders only,
   so linking many hotkeys that never spend costs nothing.

The cumulative spend of the linked hotkeys in uusd (rounded down) and the block it was read at go into every period
header (``gamma_spent_cum_uusd`` / ``gamma_block``), so validators can bound the gateway's gamma revenue by the chain.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
from collections import OrderedDict
from dataclasses import dataclass

from ...chain.adapter import ChainAdapter, ChainError
from ...config import Settings
from ...crypto import sr25519
from ...protocol.ledger import Rail
from ...protocol.renter import ErrorCode, GammaChallenge, GammaLink, GammaLinkRequest, Topup, link_message
from ..auth import Account
from ..billing import Billing
from ..db import Database, Tx
from ..errors import ApiError
from ..util import Clock

log = logging.getLogger(__name__)

UNITS_PER_UUSD = 1_000  # 10^9 gamma units per USD, 10^6 uusd per USD
CHALLENGE_TTL_MS = 10 * 60_000
MAX_CHALLENGES_PER_ACCOUNT = 5
MAX_CHALLENGES = 100_000  # open challenges of all accounts together
META_SPENT_CUM = "gamma_spent_cum_uusd"
META_SPENT_UNITS = "gamma_spent_units_cum"  # the linked hotkeys' spends in units (the running sum behind the uusd)
META_SPENT_BLOCK = "gamma_block"
LINK_LOOKUP_CHUNK = 500  # link rows read per query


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
        self._pending: OrderedDict[str, _Pending] = OrderedDict()  # in creation order, so in expiry order
        self._open: dict[str, int] = {}  # account_id -> its open challenges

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
        """A single-use challenge for ``account`` (valid 10 minutes).

        Raises:
            ApiError: RATE_LIMITED when the account (or the gateway) has too many open challenges.
        """
        self._require_enabled()
        now = self._clock()
        self._expire(now)
        if self._open.get(account.account_id, 0) >= MAX_CHALLENGES_PER_ACCOUNT:
            raise ApiError(ErrorCode.RATE_LIMITED, f"at most {MAX_CHALLENGES_PER_ACCOUNT} link challenges may be open; "
                                                   "use one or let it expire")
        if len(self._pending) >= MAX_CHALLENGES:
            raise ApiError(ErrorCode.RATE_LIMITED, "too many open link challenges, try again later")
        expires = now + CHALLENGE_TTL_MS
        text = link_message(account.account_id, secrets.token_hex(16), expires)
        self._pending[text] = _Pending(account.account_id, expires)
        self._open[account.account_id] = self._open.get(account.account_id, 0) + 1
        return GammaChallenge(challenge=text, expires_ms=expires)

    def _expire(self, now: int) -> None:
        while self._pending:
            text, pending = next(iter(self._pending.items()))
            if pending.expires_ms > now:
                return
            self._forget(text)

    def _forget(self, challenge: str) -> None:
        pending = self._pending.pop(challenge, None)
        if pending is None:
            return
        left = self._open.get(pending.account_id, 0) - 1
        if left > 0:
            self._open[pending.account_id] = left
        else:
            self._open.pop(pending.account_id, None)

    async def link(self, account: Account, request: GammaLinkRequest) -> GammaLink:
        """Link ``request.hotkey`` to ``account`` after checking its signature over the challenge.

        Raises:
            ApiError: INVALID_REQUEST (unknown/expired challenge), UNAUTHORIZED (bad signature), FORBIDDEN
                (hotkey linked to another account, or the account has ``gamma_max_links_per_account`` hotkeys).
        """
        service = self._require_enabled()
        pending = self._pending.get(request.challenge)
        if pending is None or pending.account_id != account.account_id or pending.expires_ms <= self._clock():
            raise ApiError(ErrorCode.INVALID_REQUEST, "unknown or expired challenge")
        if not sr25519.verify(request.hotkey, request.challenge.encode("utf-8"), request.signature):
            raise ApiError(ErrorCode.UNAUTHORIZED, "the signature does not verify for this hotkey")
        self._forget(request.challenge)
        now = self._clock()
        cap = self._settings.gateway.gamma_max_links_per_account
        async with self._db.transaction() as tx:
            owner = await tx.scalar("SELECT account_id FROM gamma_links WHERE hotkey=?", (request.hotkey,))
            if owner is not None and owner != account.account_id:
                raise ApiError(ErrorCode.FORBIDDEN, "this hotkey is linked to another account")
            if owner is None:
                linked = await tx.scalar("SELECT COUNT(*) FROM gamma_links WHERE account_id=?",
                                         (account.account_id,), 0)
                if linked >= cap:
                    raise ApiError(ErrorCode.FORBIDDEN, f"at most {cap} hotkeys may be linked to one account")
                await tx.execute("INSERT INTO gamma_links(hotkey, account_id, linked_ms) VALUES(?, ?, ?)",
                                 (request.hotkey, account.account_id, now))
            linked_ms = await tx.scalar("SELECT linked_ms FROM gamma_links WHERE hotkey=?", (request.hotkey,))
        log.info("gamma hotkey linked", extra={"event": "gamma_linked", "account_id": account.account_id,
                                               "hotkey": request.hotkey})
        return GammaLink(hotkey=request.hotkey, linked_ms=int(linked_ms), service_hotkey=service,
                         netuid=self._settings.netuid)

    # ------------------------------------------------------------------ crediting

    async def poll_once(self) -> int:
        """Read every hotkey's spend at the service hotkey at the finalized head (one chain read) and credit the
        increases of the linked hotkeys, in one transaction with the cumulative spend for the period headers. Only
        the link rows of hotkeys that spent are read (by key, :data:`LINK_LOOKUP_CHUNK` at a time), so a poll costs
        as much as there are spenders, however many hotkeys are linked; the cumulative spend is kept as a running
        sum (:data:`META_SPENT_UNITS`).

        Returns the number of credits written. Raises :class:`ChainError` on chain failures (nothing is written).
        """
        service = self._service_hotkey
        if not self.enabled or service is None:
            return 0
        block = await self._chain.finalized_block()
        spends = await self._chain.gamma_spends(self._settings.netuid, service, block)
        hotkeys = sorted(spends)
        credits = 0
        async with self._db.transaction() as tx:
            raw = await tx.get_meta(META_SPENT_UNITS)
            total = int(raw) if raw is not None else int(await tx.scalar(
                "SELECT COALESCE(SUM(spent_units), 0) FROM gamma_links", (), 0))
            for at in range(0, len(hotkeys), LINK_LOOKUP_CHUNK):
                chunk = hotkeys[at:at + LINK_LOOKUP_CHUNK]
                marks = ", ".join("?" for _ in chunk)
                query = f"SELECT hotkey, account_id, spent_units FROM gamma_links WHERE hotkey IN ({marks})"  # noqa: S608
                for link in await tx.all(query + " ORDER BY hotkey", chunk):
                    hotkey, before = str(link["hotkey"]), int(link["spent_units"])
                    spent = spends[hotkey]
                    if spent < before:
                        log.warning("gamma_spent went down; ignoring", extra={"event": "gamma_regressed",
                                                                             "hotkey": hotkey})
                    elif spent > before:
                        total += spent - before
                        if await self._credit(tx, hotkey, str(link["account_id"]), before, spent, block):
                            credits += 1
            await tx.set_meta(META_SPENT_UNITS, str(total))
            await tx.set_meta(META_SPENT_CUM, str(total // UNITS_PER_UUSD))
            await tx.set_meta(META_SPENT_BLOCK, str(block))
        return credits

    async def _credit(self, tx: Tx, hotkey: str, account_id: str, before: int, spent: int, block: int) -> bool:
        """Record a linked hotkey's grown spend and credit the whole uusd it added. Returns whether it credited."""
        uusd = spent // UNITS_PER_UUSD - before // UNITS_PER_UUSD
        await tx.execute("UPDATE gamma_links SET spent_units=?, spent_block=? WHERE hotkey=?", (spent, block, hotkey))
        if uusd > 0:
            await self._billing.credit(tx, account_id, Rail.GAMMA, uusd, f"gamma:{hotkey}:{block}", f"{hotkey}:{block}")
        return uusd > 0

    async def run(self) -> None:
        """Poll forever (chain failures are logged and retried next round)."""
        while True:
            try:
                await self.poll_once()
            except ChainError as exc:
                log.warning("gamma poll failed: %s", type(exc).__name__, extra={"event": "gamma_poll_failed"})
            await asyncio.sleep(self._poll_interval_s)
