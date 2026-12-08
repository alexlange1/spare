"""``btauth/1`` (``bittensor.http_auth``) for Spare: the one place where requests are hotkey-signed and checked.

Every authenticated hop in Spare uses it: miner hosts dialling ``WS /v1/hub`` on the gateway and
``WS /v1/probe`` on validators, validators calling the gateway relay, and the optional public miner endpoint.

Rules this module enforces so callers cannot get them wrong:

* **sr25519 only.** The verifier always passes ``expected_crypto_type=CRYPTO_SR25519`` explicitly; the
  request's ``X-Bittensor-Crypto`` header is never trusted, and a request declaring another scheme fails.
* **Receiver-bound.** Every request names its receiving hotkey and the verifier requires it to be its own.
* **Exact bytes.** The signature covers the method, the request target exactly as sent (raw path plus
  ``?query``, percent-encoding untouched) and the SHA-256 of the raw body. Servers hash the body before
  parsing it; a WebSocket upgrade is a ``GET`` with an empty body.
* **Fresh nonces.** Every signature gets a new, strictly increasing nanosecond nonce, so retries and bursts
  never collide with the receiver's replay store.

Failures map to two typed errors: :class:`Unauthenticated` (HTTP 401: malformed, stale, replayed, wrong
receiver, bad signature) and :class:`Forbidden` (HTTP 403: a valid signature from a hotkey the ``allowed``
policy rejects). Their messages are safe to return to the caller.
"""

from __future__ import annotations

import inspect
import logging
import threading
import time
import urllib.parse
from collections.abc import Awaitable, Callable, Generator, Mapping
from typing import Any

import httpx
from bittensor import CRYPTO_SR25519
from bittensor import http_auth as _http_auth
from fastapi import HTTPException, Request, WebSocket, status
from starlette.requests import HTTPConnection
from websockets.uri import parse_uri

from ..chain.keys import KeyBundle

log = logging.getLogger(__name__)

PROTOCOL = _http_auth.PROTOCOL
DEFAULT_MAX_AGE_S = _http_auth.DEFAULT_MAX_AGE
DEFAULT_ALLOWED_SKEW_S = _http_auth.DEFAULT_ALLOWED_SKEW
NONCE_HEADER = _http_auth.HEADER_NONCE  # the signer's fresh nanosecond nonce (decimal)
AUTH_HEADERS = (
    _http_auth.HEADER_VERSION,
    _http_auth.HEADER_HOTKEY,
    _http_auth.HEADER_RECEIVER,
    _http_auth.HEADER_NONCE,
    _http_auth.HEADER_CRYPTO,
    _http_auth.HEADER_SIGNATURE,
)
WS_POLICY_VIOLATION = status.WS_1008_POLICY_VIOLATION
_PATH_SAFE = "/:@!$&'()*+,;=-._~"  # RFC 3986 pchar delimiters kept as-is when re-encoding a decoded path

NonceStore = _http_auth.NonceStore
InMemoryNonceStore = _http_auth.InMemoryNonceStore

#: ``allowed(caller_ss58) -> bool``: may this authenticated hotkey use the route?
Allowed = Callable[[str], bool]
#: Like :data:`Allowed`, but may also be a coroutine function (e.g. a metagraph lookup).
AsyncAllowed = Callable[[str], bool | Awaitable[bool]]


class BtAuthError(Exception):
    """A request failed btauth. ``status_code`` is the HTTP status to answer; the message is safe to return."""

    status_code: int = status.HTTP_401_UNAUTHORIZED

    def __init__(self, detail: str, *, kind: str = "") -> None:
        super().__init__(detail)
        self.detail = detail
        self.kind = kind or type(self).__name__


class Unauthenticated(BtAuthError):
    """HTTP 401: the request does not prove who sent it, to whom, or when (or it was already used)."""

    status_code = status.HTTP_401_UNAUTHORIZED


class Forbidden(BtAuthError):
    """HTTP 403: the signature is valid but the caller's hotkey is not allowed here."""

    status_code = status.HTTP_403_FORBIDDEN

    def __init__(self, detail: str, *, caller_ss58: str) -> None:
        super().__init__(detail, kind="Forbidden")
        self.caller_ss58 = caller_ss58


# ---------------------------------------------------------------------------------------------- signing

_nonce_lock = threading.Lock()
_last_nonce_ns = 0


def fresh_nonce_ns() -> int:
    """Wall-clock nanoseconds, strictly increasing within this process.

    ``time.time_ns()`` has only microsecond resolution on some platforms, so two requests signed in the same
    tick would otherwise share a nonce and the second would be rejected as a replay.
    """
    global _last_nonce_ns
    with _nonce_lock:
        _last_nonce_ns = max(time.time_ns(), _last_nonce_ns + 1)
        return _last_nonce_ns


def _hotkey(bundle: KeyBundle) -> Any:
    if bundle.hotkey is None:
        raise ValueError("btauth signing needs a key bundle with a hotkey")
    return bundle.hotkey


def sign_headers(
    bundle: KeyBundle,
    *,
    method: str,
    path: str,
    body: bytes = b"",
    receiver_ss58: str,
    nonce_ns: int | None = None,
) -> dict[str, str]:
    """btauth headers for one request signed by ``bundle``'s hotkey for ``receiver_ss58``.

    ``path`` is the request target exactly as it will be sent: the raw path plus ``?query`` if any.
    ``nonce_ns`` is for tests; by default every call takes a fresh nonce (:func:`fresh_nonce_ns`).

    Raises:
        ValueError: the bundle has no hotkey, ``receiver_ss58`` is empty or ``path`` is not a request target.
    """
    if not receiver_ss58:
        raise ValueError("btauth requests must be bound to a receiver hotkey")
    if not path.startswith("/"):
        raise ValueError("path must be the request target, starting with '/'")
    return _http_auth.sign(
        _hotkey(bundle),
        method=method,
        path=path,
        body=body,
        receiver_ss58=receiver_ss58,
        nonce_ns=fresh_nonce_ns() if nonce_ns is None else nonce_ns,
    )


class BtAuth(httpx.Auth):
    """httpx authentication that signs every request (sync or async client) with a fresh nonce.

    The signed target is the URL's raw path and query exactly as httpx sends them; the body is read first
    (``requires_request_body``). Retries go through ``auth_flow`` again and so are signed anew.
    """

    requires_request_body = True

    def __init__(self, bundle: KeyBundle, receiver_ss58: str) -> None:
        _hotkey(bundle)
        if not receiver_ss58:
            raise ValueError("btauth requests must be bound to a receiver hotkey")
        self._bundle = bundle
        self._receiver = receiver_ss58

    @property
    def receiver_ss58(self) -> str:
        return self._receiver

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        """Sign ``request`` in place and send it."""
        request.headers.update(
            sign_headers(
                self._bundle,
                method=request.method,
                path=request.url.raw_path.decode("ascii"),
                body=request.content,
                receiver_ss58=self._receiver,
            )
        )
        yield request


def websocket_target(url: str) -> str:
    """The request target a WebSocket client sends for ``url`` (path or ``/``, plus ``?query``), as signed."""
    return parse_uri(url).resource_name


def websocket_headers(bundle: KeyBundle, url: str, *, receiver_ss58: str) -> dict[str, str]:
    """btauth headers for the upgrade request of ``url`` (``ws://`` or ``wss://``): a ``GET`` with no body.

    Pass them as ``additional_headers`` to ``websockets.connect``; sign right before connecting, since the
    receiver accepts a nonce only within its freshness window (10 s by default).
    """
    return sign_headers(bundle, method="GET", path=websocket_target(url), body=b"", receiver_ss58=receiver_ss58)


# ---------------------------------------------------------------------------------------------- verifying


def verify_headers(
    headers: Mapping[str, str],
    body: bytes,
    *,
    method: str,
    path: str,
    self_hotkey_ss58: str,
    allowed: Allowed | None = None,
    nonce_store: NonceStore | None = None,
    max_age_s: float = DEFAULT_MAX_AGE_S,
    allowed_skew_s: float = DEFAULT_ALLOWED_SKEW_S,
    now_ns: int | None = None,
) -> str:
    """Authenticate one request and return the caller's hotkey (SS58).

    ``body`` must be the raw received bytes and ``path`` the received target (raw path plus ``?query``).
    ``nonce_store`` defaults to the SDK's process-wide store; servers with several workers need a shared one.
    The replay store records a nonce only after its signature verifies.

    Raises:
        Unauthenticated: malformed headers, wrong receiver, stale or replayed nonce, bad signature, or a
            scheme other than sr25519.
        Forbidden: ``allowed`` returned False for the authenticated caller.
    """
    try:
        caller = _http_auth.verify(
            headers,
            body,
            method=method,
            path=path,
            self_hotkey_ss58=self_hotkey_ss58,
            expected_crypto_type=CRYPTO_SR25519,
            max_age=max_age_s,
            allowed_skew=allowed_skew_s,
            require_receiver=True,
            nonce_store=nonce_store,
            now_ns=now_ns,
        )
    except _http_auth.AuthError as exc:
        log.info("btauth rejected", extra={"event": "btauth_rejected", "reason": type(exc).__name__,
                                           "method": method.upper()})
        raise Unauthenticated(str(exc), kind=type(exc).__name__) from None
    if allowed is not None and not allowed(caller.hotkey_ss58):
        raise _forbidden(caller.hotkey_ss58, method)
    return caller.hotkey_ss58


def _forbidden(caller_ss58: str, method: str) -> Forbidden:
    log.info("btauth caller not allowed", extra={"event": "btauth_forbidden", "caller": caller_ss58,
                                                 "method": method.upper()})
    return Forbidden("this hotkey is not allowed to use this endpoint", caller_ss58=caller_ss58)


async def _check_allowed(allowed: AsyncAllowed | None, caller_ss58: str, method: str) -> None:
    if allowed is None:
        return
    verdict = allowed(caller_ss58)
    if inspect.isawaitable(verdict):
        verdict = await verdict
    if not verdict:
        raise _forbidden(caller_ss58, method)


def request_target(conn: HTTPConnection) -> str:
    """The request target as the client sent and signed it: the raw (still percent-encoded) path plus
    ``?query``. Falls back to the decoded path when the server provides no ``raw_path``."""
    raw = conn.scope.get("raw_path")
    target = raw.decode("latin-1") if raw else urllib.parse.quote(conn.scope.get("path", "/"), safe=_PATH_SAFE)
    query = conn.scope.get("query_string", b"")
    if query:
        target += "?" + query.decode("latin-1")
    return target


SelfHotkey = str | Callable[[], str]


def _resolve(self_hotkey: SelfHotkey) -> str:
    return self_hotkey() if callable(self_hotkey) else self_hotkey


def btauth_dependency(
    self_hotkey: SelfHotkey,
    *,
    allowed: AsyncAllowed | None = None,
    nonce_store: NonceStore | None = None,
    max_age_s: float = DEFAULT_MAX_AGE_S,
    allowed_skew_s: float = DEFAULT_ALLOWED_SKEW_S,
) -> Callable[[Request], Awaitable[str]]:
    """A FastAPI dependency for signed HTTP routes; it resolves to the caller's hotkey (SS58).

    ``self_hotkey`` is this server's hotkey, or a callable returning it (read per request). ``allowed`` may be
    sync or async. The raw body is read (and cached by Starlette) before any parsing, so routes can still
    declare body models. Failures raise ``HTTPException`` 401 (with ``WWW-Authenticate: btauth/1``) or 403.

    Example::

        caller = btauth_dependency(settings.owner_hotkey, allowed=has_validator_permit)

        @router.post("/v1/relay/nonce")
        async def relay_nonce(req: NonceRelay, hotkey: str = Depends(caller)) -> ...: ...
    """

    async def authenticated_caller(request: Request) -> str:
        body = await request.body()
        try:
            caller = verify_headers(
                request.headers,
                body,
                method=request.method,
                path=request_target(request),
                self_hotkey_ss58=_resolve(self_hotkey),
                nonce_store=nonce_store,
                max_age_s=max_age_s,
                allowed_skew_s=allowed_skew_s,
            )
            await _check_allowed(allowed, caller, request.method)
        except BtAuthError as exc:
            raise http_exception(exc) from None
        return caller

    return authenticated_caller


def http_exception(exc: BtAuthError) -> HTTPException:
    """The FastAPI ``HTTPException`` for a btauth failure (401 carries ``WWW-Authenticate: btauth/1``)."""
    headers = {"WWW-Authenticate": PROTOCOL} if exc.status_code == status.HTTP_401_UNAUTHORIZED else None
    return HTTPException(status_code=exc.status_code, detail=exc.detail, headers=headers)


async def verify_websocket(
    websocket: WebSocket,
    *,
    self_hotkey_ss58: str,
    allowed: AsyncAllowed | None = None,
    nonce_store: NonceStore | None = None,
    max_age_s: float = DEFAULT_MAX_AGE_S,
    allowed_skew_s: float = DEFAULT_ALLOWED_SKEW_S,
) -> str:
    """Authenticate a WebSocket upgrade request (``GET``, empty body) before ``accept()``.

    Returns the caller's hotkey. On :class:`BtAuthError` the caller should close the socket with
    :data:`WS_POLICY_VIOLATION` without accepting it (the server then answers the upgrade with HTTP 403);
    :func:`authenticate_websocket` does exactly that.

    Raises:
        Unauthenticated, Forbidden: as :func:`verify_headers`.
    """
    caller = verify_headers(
        websocket.headers,
        b"",
        method="GET",
        path=request_target(websocket),
        self_hotkey_ss58=self_hotkey_ss58,
        nonce_store=nonce_store,
        max_age_s=max_age_s,
        allowed_skew_s=allowed_skew_s,
    )
    await _check_allowed(allowed, caller, "GET")
    return caller


async def authenticate_websocket(
    websocket: WebSocket,
    *,
    self_hotkey_ss58: str,
    allowed: AsyncAllowed | None = None,
    nonce_store: NonceStore | None = None,
    max_age_s: float = DEFAULT_MAX_AGE_S,
    allowed_skew_s: float = DEFAULT_ALLOWED_SKEW_S,
) -> str | None:
    """:func:`verify_websocket`, closing the unaccepted socket with code 1008 on failure (returns None)."""
    try:
        return await verify_websocket(
            websocket,
            self_hotkey_ss58=self_hotkey_ss58,
            allowed=allowed,
            nonce_store=nonce_store,
            max_age_s=max_age_s,
            allowed_skew_s=allowed_skew_s,
        )
    except BtAuthError as exc:
        await websocket.close(code=WS_POLICY_VIOLATION, reason=exc.detail[:120])
        return None


__all__ = [
    "AUTH_HEADERS",
    "DEFAULT_ALLOWED_SKEW_S",
    "DEFAULT_MAX_AGE_S",
    "PROTOCOL",
    "WS_POLICY_VIOLATION",
    "Allowed",
    "AsyncAllowed",
    "BtAuth",
    "BtAuthError",
    "Forbidden",
    "InMemoryNonceStore",
    "NONCE_HEADER",
    "NonceStore",
    "Unauthenticated",
    "authenticate_websocket",
    "btauth_dependency",
    "fresh_nonce_ns",
    "http_exception",
    "request_target",
    "sign_headers",
    "verify_headers",
    "verify_websocket",
    "websocket_headers",
    "websocket_target",
]
