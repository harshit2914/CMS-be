"""MoonDive standard response shape: { success, message, data }.

Rules:
- Every route returns ok(...). Errors are raised (see app.core.errors), never returned.
- The HTTP status is set on the route decorator (status_code=HTTPStatus.CREATED) or by
  the error type, never by putting success: false in a 200.
- message comes from app.core.messages.
"""
from typing import Any

ApiBody = dict[str, Any]


def ok(message: str, data: Any = None) -> ApiBody:
    return {"success": True, "message": message, "data": data}


def fail(message: str, data: Any = None) -> ApiBody:
    return {"success": False, "message": message, "data": data}
