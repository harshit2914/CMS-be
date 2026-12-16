"""Shared FastAPI dependencies."""
from collections.abc import Iterator

from fastapi import Request
from sqlalchemy.orm import Session

from app.database.connection import session_scope


def get_session(request: Request) -> Iterator[Session]:
    """One transaction per request (a tenant scope set in it ends with it)."""
    with session_scope(request.app.state.session_factory) as session:
        yield session
