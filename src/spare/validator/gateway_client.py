"""The validator's client of the gateway (docs/ARCHITECTURE.md §7).

Three faces, one ``httpx.AsyncClient``:

* **renter** (bearer API key): hidden jobs rent phones exactly like any agent does;
* **ledger** (public): head, period files, available sets, receipts, allocation candidates, the trust message;
* **relay** (btauth, validator permit): the fallback path for liveness nonces and bundles (D8).

Errors: :class:`GatewayUnavailable` for transport failures and 5xx answers (the gateway is down or withholding:
never the miner's fault, except ``ACTION_TIMEOUT`` and the relay's ``DEVICE_REFUSED``, which report the phone),
:class:`GatewayRequestError` for other non-2xx answers, with the parsed ``ErrorBody`` code when the gateway sent one.
Calls the gateway answers only after waiting for a phone (a lease start, an action, a release, a relayed nonce) take
a per-request ``timeout_s``: callers pass more than the gateway's own wait, so a silent phone is answered by the
gateway (a failed lease, ``ACTION_TIMEOUT``) and only a gateway that does not answer at all times out here. Nothing
here logs the API key.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx
from pydantic import TypeAdapter, ValidationError

from ..chain.keys import KeyBundle
from ..net.btauth import BtAuth
from ..protocol.attest import AttestationBundle, NonceRequest, NonceResponse
from ..protocol.devices import Offer
from ..protocol.leases import Action, ActionResult, Lease, LeaseCreate
from ..protocol.ledger import PeriodFile
from ..protocol.receipts import Receipt
from ..protocol.renter import AccountCreated, Balance, ErrorBody, ErrorCode, LeaseClosed, Topup, TopupCreate
from ..protocol.status import LedgerHead
from ..protocol.trust import parse_trust_message

logger = logging.getLogger(__name__)

_SIG_RE = re.compile(r"^[0-9a-f]{128}$")
_ACTION = TypeAdapter(Action)
_OFFERS = TypeAdapter(list[Offer])
_RECEIPTS = TypeAdapter(list[Receipt])
_STRINGS = TypeAdapter(list[str])
_BUNDLES = TypeAdapter(list[AttestationBundle])
DEFAULT_TIMEOUT_S = 15.0
MAX_TRUST_BYTES = 4096


class GatewayError(Exception):
    """Base class for gateway client failures."""


class GatewayUnavailable(GatewayError):
    """Transport failure, timeout or a 5xx answer (``status``/``code`` set for an HTTP answer). On the relay,
    ``code`` tells the phone's own failures (``ACTION_TIMEOUT``, ``DEVICE_REFUSED``) apart from the gateway's."""

    def __init__(self, message: str, *, status: int | None = None, code: ErrorCode | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class GatewayRequestError(GatewayError):
    """A non-2xx answer other than 5xx. ``code`` is the ``ErrorBody`` code when the gateway sent one."""

    def __init__(self, status: int, code: ErrorCode | None, message: str) -> None:
        super().__init__(f"HTTP {status} {code.value if code else ''} {message}".strip())
        self.status = status
        self.code = code


class GatewayProtocolError(GatewayError):
    """The gateway answered 2xx with a body that is not the documented model."""


@dataclass(frozen=True)
class TrustDocument:
    """``GET /v1/trust`` (:class:`~spare.protocol.trust.TrustInfo`): the owner-coldkey-signed message naming the
    gateway key and the buyback coldkey.

    Only ``message`` and ``signature`` are trusted, after :meth:`verify`; the gateway key and buyback coldkey are
    parsed from the signed message itself (:func:`~spare.protocol.trust.parse_trust_message`), never from unsigned
    fields of the response. A message without a buyback coldkey is refused.
    """

    message: str
    signature: str
    gateway_key: str
    buyback_coldkey: str
    revision: int

    @classmethod
    def parse(cls, payload: Any) -> TrustDocument:
        """Parse the response body (``message`` plus ``signature`` or ``sig``)."""
        if not isinstance(payload, dict):
            raise GatewayProtocolError("trust document is not an object")
        message = payload.get("message")
        signature = payload.get("signature", payload.get("sig"))
        if not isinstance(message, str) or not isinstance(signature, str):
            raise GatewayProtocolError("trust document needs 'message' and 'signature'")
        signature = signature.lower().removeprefix("0x")
        parsed = parse_trust_message(message)
        if parsed is None or not parsed[1] or not _SIG_RE.match(signature):
            raise GatewayProtocolError("trust document message or signature is malformed")
        gateway_key, buyback_coldkey, revision = parsed
        return cls(message=message, signature=signature, gateway_key=gateway_key, buyback_coldkey=buyback_coldkey,
                   revision=revision)

    def verify(self, owner_coldkey_ss58: str) -> bool:
        """True if the subnet owner coldkey signed ``message`` (sr25519 over the ASCII bytes)."""
        from ..crypto import sr25519

        return sr25519.verify(owner_coldkey_ss58, self.message.encode("ascii"), self.signature)


class GatewayClient:
    """Async client for one gateway. Create it once and :meth:`aclose` it on shutdown."""

    def __init__(self, base_url: str, *, api_key: str | None = None, relay_signer: KeyBundle | None = None,
                 gateway_hotkey: Callable[[], str | None] | None = None,
                 transport: httpx.AsyncBaseTransport | None = None, timeout_s: float = DEFAULT_TIMEOUT_S) -> None:
        self._client = httpx.AsyncClient(base_url=base_url.rstrip("/"), transport=transport, timeout=timeout_s,
                                         follow_redirects=False)
        self._api_key = api_key
        self._relay_signer = relay_signer
        self._gateway_hotkey = gateway_hotkey or (lambda: None)

    @property
    def base_url(self) -> str:
        return str(self._client.base_url)

    @property
    def has_api_key(self) -> bool:
        return self._api_key is not None

    def set_api_key(self, api_key: str) -> None:
        self._api_key = api_key

    async def aclose(self) -> None:
        await self._client.aclose()

    # ------------------------------------------------------------------ plumbing

    async def _request(self, method: str, path: str, *, json_body: Any = None, auth: str = "none",
                       params: dict[str, Any] | None = None, timeout_s: float | None = None) -> httpx.Response:
        headers: dict[str, str] = {}
        request_auth: httpx.Auth | None = None
        if auth == "bearer":
            if self._api_key is None:
                raise GatewayRequestError(401, ErrorCode.UNAUTHORIZED, "no renter API key configured")
            headers["Authorization"] = f"Bearer {self._api_key}"
        elif auth == "btauth":
            receiver = self._gateway_hotkey()
            if self._relay_signer is None or not receiver:
                raise GatewayUnavailable("relay needs the validator key and the gateway hotkey")
            request_auth = BtAuth(self._relay_signer, receiver)
        try:
            response = await self._client.request(
                method, path, json=json_body, headers=headers, params=params,
                auth=request_auth if request_auth is not None else httpx.USE_CLIENT_DEFAULT,
                timeout=timeout_s if timeout_s is not None else httpx.USE_CLIENT_DEFAULT)
        except httpx.HTTPError as exc:
            raise GatewayUnavailable(f"{method} {path}: {type(exc).__name__}") from exc
        if response.status_code >= 400:
            error = _request_error(response)
            if response.status_code >= 500:
                raise GatewayUnavailable(f"{method} {path}: {error}", status=error.status, code=error.code)
            raise error
        return response

    @staticmethod
    def _json(response: httpx.Response) -> Any:
        try:
            return response.json()
        except ValueError as exc:
            raise GatewayProtocolError(f"{response.request.url.path}: body is not JSON") from exc

    def _model(self, response: httpx.Response, model: Any) -> Any:
        try:
            if isinstance(model, TypeAdapter):
                return model.validate_python(self._json(response))
            return model.model_validate(self._json(response))
        except ValidationError as exc:
            raise GatewayProtocolError(f"{response.request.url.path}: {exc.errors()[0]['msg']}") from exc

    # ------------------------------------------------------------------ renter

    async def create_account(self) -> AccountCreated:
        return self._model(await self._request("POST", "/v1/accounts"), AccountCreated)

    async def balance(self) -> Balance:
        return self._model(await self._request("GET", "/v1/balance", auth="bearer"), Balance)

    async def topup(self, body: TopupCreate) -> Topup:
        response = await self._request("POST", "/v1/topups", json_body=body.model_dump(mode="json"), auth="bearer")
        return self._model(response, Topup)

    async def devices(self) -> list[Offer]:
        return self._model(await self._request("GET", "/v1/devices", auth="bearer"), _OFFERS)

    async def create_lease(self, body: LeaseCreate, *, timeout_s: float | None = None) -> Lease:
        response = await self._request("POST", "/v1/leases", json_body=body.model_dump(mode="json", exclude_none=True),
                                       auth="bearer", timeout_s=timeout_s)
        return self._model(response, Lease)

    async def get_lease(self, lease_id: str) -> Lease | LeaseClosed:
        payload = self._json(await self._request("GET", f"/v1/leases/{lease_id}", auth="bearer"))
        try:
            if isinstance(payload, dict) and "lease" in payload:
                return LeaseClosed.model_validate(payload)
            return Lease.model_validate(payload)
        except ValidationError as exc:
            raise GatewayProtocolError(f"lease {lease_id}: {exc.errors()[0]['msg']}") from exc

    async def action(self, lease_id: str, action: Action, *, timeout_s: float | None = None) -> ActionResult:
        body = _ACTION.dump_python(action, mode="json")
        response = await self._request("POST", f"/v1/leases/{lease_id}/actions", json_body=body, auth="bearer",
                                       timeout_s=timeout_s)
        return self._model(response, ActionResult)

    async def release(self, lease_id: str, *, timeout_s: float | None = None) -> LeaseClosed:
        response = await self._request("DELETE", f"/v1/leases/{lease_id}", auth="bearer", timeout_s=timeout_s)
        return self._model(response, LeaseClosed)

    # ------------------------------------------------------------------ ledger

    async def ledger_head(self) -> LedgerHead | None:
        """The latest closed period, or None while the gateway has not closed any."""
        try:
            response = await self._request("GET", "/v1/ledger/head")
        except GatewayRequestError as exc:
            if exc.status == 404:
                return None
            raise
        return self._model(response, LedgerHead)

    async def period_file(self, period: int) -> PeriodFile | None:
        """The period file, or None if the gateway does not serve it (404)."""
        try:
            response = await self._request("GET", f"/v1/ledger/periods/{period}")
        except GatewayRequestError as exc:
            if exc.status == 404:
                return None
            raise
        return self._model(response, PeriodFile)

    async def available(self, period: int) -> list[str]:
        return self._model(await self._request("GET", f"/v1/ledger/periods/{period}/available"), _STRINGS)

    async def receipts(self, period: int, index: int) -> list[Receipt]:
        response = await self._request("GET", f"/v1/ledger/periods/{period}/leaves/{index}/receipts")
        return self._model(response, _RECEIPTS)

    async def candidates(self, period: int, index: int) -> list[str]:
        response = await self._request("GET", f"/v1/ledger/periods/{period}/leaves/{index}/candidates")
        return self._model(response, _STRINGS)

    async def trust(self) -> TrustDocument:
        response = await self._request("GET", "/v1/trust")
        if len(response.content) > MAX_TRUST_BYTES:
            raise GatewayProtocolError("trust document too large")
        return TrustDocument.parse(self._json(response))

    # ------------------------------------------------------------------ relay

    async def relay_nonce(self, request: NonceRequest, *, timeout_s: float | None = None) -> NonceResponse:
        response = await self._request("POST", "/v1/relay/nonce", json_body=request.model_dump(mode="json"),
                                       auth="btauth", timeout_s=timeout_s)
        return self._model(response, NonceResponse)

    async def relay_bundles(self, attest_period: int | None = None) -> list[AttestationBundle]:
        params = None if attest_period is None else {"attest_period": attest_period}
        response = await self._request("GET", "/v1/relay/bundles", auth="btauth", params=params)
        return self._model(response, _BUNDLES)


def _request_error(response: httpx.Response) -> GatewayRequestError:
    code: ErrorCode | None = None
    message = ""
    try:
        body = ErrorBody.model_validate(response.json())
        code, message = body.error, body.message
    except (ValueError, ValidationError):
        message = response.reason_phrase
    return GatewayRequestError(response.status_code, code, message)
