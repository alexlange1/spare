"""Renter-facing errors: every failure leaves the gateway as an :class:`~spare.protocol.renter.ErrorBody`."""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from ..protocol.renter import ERROR_STATUS, ErrorBody, ErrorCode

log = logging.getLogger(__name__)

MAX_MESSAGE = 500

_STATUS_CODES: dict[int, ErrorCode] = {
    401: ErrorCode.UNAUTHORIZED,
    403: ErrorCode.FORBIDDEN,
    404: ErrorCode.LEASE_NOT_FOUND,
    405: ErrorCode.INVALID_REQUEST,
    409: ErrorCode.LEASE_NOT_ACTIVE,
    413: ErrorCode.INVALID_REQUEST,
    422: ErrorCode.INVALID_REQUEST,
    429: ErrorCode.RATE_LIMITED,
}


class ApiError(Exception):
    """A typed renter error. The message is shown to the renter, so it must never contain secrets."""

    def __init__(self, code: ErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message[:MAX_MESSAGE]

    @property
    def status(self) -> int:
        return ERROR_STATUS[self.code]

    def body(self) -> ErrorBody:
        return ErrorBody(error=self.code, message=self.message)


def error_response(code: ErrorCode, message: str, headers: dict[str, str] | None = None) -> JSONResponse:
    """A JSON :class:`ErrorBody` response with the status from :data:`ERROR_STATUS`."""
    body = ErrorBody(error=code, message=message[:MAX_MESSAGE])
    return JSONResponse(body.model_dump(mode="json"), status_code=ERROR_STATUS[code], headers=headers)


def install_error_handlers(app: FastAPI) -> None:
    """Map :class:`ApiError`, validation errors and HTTP exceptions to :class:`ErrorBody` responses."""

    @app.exception_handler(ApiError)
    async def _api_error(_request: Request, exc: ApiError) -> JSONResponse:
        return error_response(exc.code, exc.message)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
        first = exc.errors()[0] if exc.errors() else {}
        where = ".".join(str(p) for p in first.get("loc", ()))
        return error_response(ErrorCode.INVALID_REQUEST, f"{where}: {first.get('msg', 'invalid request')}")

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = _STATUS_CODES.get(exc.status_code, ErrorCode.INTERNAL)
        headers = dict(exc.headers) if exc.headers else None
        message = exc.detail if isinstance(exc.detail, str) else code.value
        if code is ErrorCode.LEASE_NOT_FOUND and exc.status_code == 404 and message == "Not Found":
            message = "not found"
        return error_response(code, message, headers)

    @app.exception_handler(Exception)
    async def _unexpected(_request: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled error", extra={"event": "internal_error", "reason": type(exc).__name__})
        return error_response(ErrorCode.INTERNAL, "internal error")
