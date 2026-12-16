"""Rate limits per client IP (slowapi): sign-in steps and license issuing."""
from http import HTTPStatus

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.core.messages import Messages
from app.core.responses import fail

limiter = Limiter(key_func=get_remote_address)


def register_rate_limit(app: FastAPI) -> None:
    app.state.limiter = limiter

    @app.exception_handler(RateLimitExceeded)
    async def _too_many(_: Request, exc: RateLimitExceeded) -> JSONResponse:
        return JSONResponse(status_code=HTTPStatus.TOO_MANY_REQUESTS,
                            content=fail(Messages.RATE_LIMITED.format(detail=exc.detail)))
