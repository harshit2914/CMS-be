"""Typed API errors and the global handlers, so every error leaves in the standard shape.

Rules:
- Raise a typed error (NotFoundError, UnprocessableError...) instead of picking a status
  code by hand. Messages come from app.core.messages.
- Never swallow an exception. Catch only what you can handle, log it, and either
  recover on purpose or re-raise as a typed error with `from exc`.
- Anything unexpected reaches the catch-all handler: logged with a stack trace,
  returned as a generic 500 (internal details never reach the client).
"""
import logging
from http import HTTPStatus
from typing import Any

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.messages import Messages
from app.core.responses import fail

log = logging.getLogger("cms")


class ApiError(Exception):
    """Base for every error the API returns on purpose."""
    status_code: HTTPStatus = HTTPStatus.INTERNAL_SERVER_ERROR

    def __init__(self, message: str, data: Any = None):
        self.message, self.data = message, data
        super().__init__(message)


class BadRequestError(ApiError):
    status_code = HTTPStatus.BAD_REQUEST


class UnauthorizedError(ApiError):
    status_code = HTTPStatus.UNAUTHORIZED


class ForbiddenError(ApiError):
    status_code = HTTPStatus.FORBIDDEN


class NotFoundError(ApiError):
    status_code = HTTPStatus.NOT_FOUND


class ConflictError(ApiError):
    status_code = HTTPStatus.CONFLICT


class PayloadTooLargeError(ApiError):
    status_code = HTTPStatus.REQUEST_ENTITY_TOO_LARGE


class UnsupportedMediaTypeError(ApiError):
    status_code = HTTPStatus.UNSUPPORTED_MEDIA_TYPE


class UnprocessableError(ApiError):
    """Request is well-formed but breaks a business rule (e.g. an invalid mapping)."""
    status_code = HTTPStatus.UNPROCESSABLE_ENTITY


class ServiceUnavailableError(ApiError):
    """A dependency we rely on (e.g. the secret store) is not configured or not reachable."""
    status_code = HTTPStatus.SERVICE_UNAVAILABLE


# Framework errors (unknown route, wrong method...) mapped to our own wording.
_HTTP_MESSAGES = {
    HTTPStatus.NOT_FOUND: Messages.ROUTE_NOT_FOUND,
    HTTPStatus.METHOD_NOT_ALLOWED: Messages.METHOD_NOT_ALLOWED,
}


def _json(status_code: int, message: str, data: Any = None) -> JSONResponse:
    return JSONResponse(status_code=status_code, content=fail(message, data))


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api_error(_: Request, exc: ApiError) -> JSONResponse:
        return _json(exc.status_code, exc.message, exc.data)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        return _json(HTTPStatus.UNPROCESSABLE_ENTITY, Messages.INVALID_REQUEST,
                     jsonable_encoder(exc.errors()))

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        status = HTTPStatus(exc.status_code)
        return _json(status, _HTTP_MESSAGES.get(status, status.phrase))

    @app.exception_handler(Exception)
    async def _unexpected(request: Request, exc: Exception) -> JSONResponse:
        log.exception("Unexpected error on %s %s", request.method, request.url.path)
        return _json(HTTPStatus.INTERNAL_SERVER_ERROR, Messages.INTERNAL_ERROR)
