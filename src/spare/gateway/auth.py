"""Anonymous renter accounts and API keys, one check for REST and MCP.

An account is created without any personal data and gets one API key ``spk_`` + 40 hex, shown once. The
gateway stores only ``SHA-256(pepper || key)``. REST routes resolve the caller with :meth:`Auth.dependency`
(``Authorization: Bearer spk_...``); the MCP server uses :class:`ApiKeyVerifier`, which runs the same lookup.
"""

from __future__ import annotations

import hashlib
import logging
import re
import secrets
from dataclasses import dataclass

from fastapi import Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from mcp.server.auth.provider import AccessToken

from ..protocol.renter import AccountCreated, ErrorCode
from .db import Database
from .errors import ApiError
from .util import Clock

log = logging.getLogger(__name__)

API_KEY_RE = re.compile(r"^spk_[0-9a-f]{40}$")
_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class Account:
    """An authenticated renter. ``renter_ref`` is private (it keys pseudonyms); never publish it."""

    account_id: str
    renter_ref: str
    frozen: bool = False


class Auth:
    """Account creation and API-key checks."""

    def __init__(self, db: Database, pepper: bytes, clock: Clock) -> None:
        self._db = db
        self._pepper = pepper
        self._clock = clock

    def key_hash(self, api_key: str) -> str:
        """``SHA-256(pepper || key)`` as hex."""
        return hashlib.sha256(self._pepper + api_key.encode("ascii")).hexdigest()

    async def create_account(self) -> AccountCreated:
        """A new anonymous account with one API key (the key is returned once and stored hashed)."""
        account_id = "acct_" + secrets.token_hex(8)
        api_key = "spk_" + secrets.token_hex(20)
        now = self._clock()
        async with self._db.transaction() as tx:
            await tx.execute("INSERT INTO accounts(account_id, renter_ref, created_ms) VALUES(?, ?, ?)",
                             (account_id, secrets.token_hex(16), now))
            await tx.execute("INSERT INTO api_keys(key_hash, account_id, created_ms) VALUES(?, ?, ?)",
                             (self.key_hash(api_key), account_id, now))
        log.info("account created", extra={"event": "account_created", "account_id": account_id})
        return AccountCreated(account_id=account_id, api_key=api_key)

    async def lookup(self, api_key: str | None) -> Account | None:
        """The account behind ``api_key``, or None for a malformed, unknown or revoked key."""
        if not api_key or not API_KEY_RE.match(api_key):
            return None
        async with self._db.read() as tx:
            row = await tx.one(
                "SELECT a.account_id, a.renter_ref, a.frozen FROM api_keys k JOIN accounts a "
                "ON a.account_id = k.account_id WHERE k.key_hash=? AND k.revoked=0", (self.key_hash(api_key),))
        if row is None:
            return None
        return Account(account_id=row["account_id"], renter_ref=row["renter_ref"], frozen=bool(row["frozen"]))

    async def account(self, account_id: str) -> Account | None:
        async with self._db.read() as tx:
            row = await tx.one("SELECT account_id, renter_ref, frozen FROM accounts WHERE account_id=?",
                               (account_id,))
        if row is None:
            return None
        return Account(account_id=row["account_id"], renter_ref=row["renter_ref"], frozen=bool(row["frozen"]))

    async def require(self, api_key: str | None) -> Account:
        """The account behind ``api_key``; raises ``ApiError(UNAUTHORIZED / FORBIDDEN)``."""
        account = await self.lookup(api_key)
        if account is None:
            raise ApiError(ErrorCode.UNAUTHORIZED, "missing or invalid API key (Authorization: Bearer spk_...)")
        if account.frozen:
            raise ApiError(ErrorCode.FORBIDDEN, "this account is frozen")
        return account

    async def dependency(self, request: Request) -> Account:
        """FastAPI dependency for bearer-authenticated renter routes."""
        credentials: HTTPAuthorizationCredentials | None = await _bearer(request)
        return await self.require(credentials.credentials if credentials else None)


class ApiKeyVerifier:
    """MCP ``TokenVerifier`` backed by :class:`Auth` (``AccessToken.client_id`` = account id)."""

    def __init__(self, auth: Auth) -> None:
        self._auth = auth

    async def verify_token(self, token: str) -> AccessToken | None:
        account = await self._auth.lookup(token)
        if account is None or account.frozen:
            return None
        return AccessToken(token="", client_id=account.account_id, scopes=[], subject=account.account_id)
