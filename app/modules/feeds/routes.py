"""Staff routes for installs and feeds (ADR-005)."""
import uuid
from http import HTTPStatus
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, StringConstraints
from sqlalchemy.orm import Session

from app.core.deps import get_session
from app.core.enums import FeedKind
from app.core.messages import Messages
from app.core.pagination import PageParams, page_out, page_params
from app.core.responses import ok
from app.core.security import (CurrentUser, can_create_enrollment, can_decrypt_feeds, can_revoke_installs,
                               can_view_feeds, can_view_installs)
from app.modules.feeds import service

router = APIRouter(prefix="/customers/{customer_id}", tags=["feeds"])


class OpenFeedBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # Trimmed before the length check, so a reason of spaces is refused (it goes into the audit trail).
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=10, max_length=500)]


@router.post("/enrollment-code", status_code=HTTPStatus.CREATED, summary="One-time code to link an ADPI install")
def create_enrollment_code(customer_id: int, actor: CurrentUser = Depends(can_create_enrollment),
                           session: Session = Depends(get_session)):
    return ok(Messages.ENROLLMENT_CODE_CREATED, service.create_enrollment_code(session, actor, customer_id))


@router.get("/installs", summary="Linked ADPI installs, newest first")
def list_installs(customer_id: int, _: CurrentUser = Depends(can_view_installs),
                  session: Session = Depends(get_session)):
    return ok(Messages.INSTALLS, service.list_installs(session, customer_id))


@router.post("/installs/{install_id}/revoke", summary="Refuse this install's feeds from now on")
def revoke_install(customer_id: int, install_id: uuid.UUID, actor: CurrentUser = Depends(can_revoke_installs),
                   session: Session = Depends(get_session)):
    return ok(Messages.INSTALL_REVOKED, service.revoke_install(session, actor, customer_id, install_id))


@router.get("/feeds", summary="Feeds received, newest first (not opened)")
def list_feeds(customer_id: int, params: PageParams = Depends(page_params), kind: FeedKind | None = None,
               _: CurrentUser = Depends(can_view_feeds), session: Session = Depends(get_session)):
    items, total = service.list_feeds(session, customer_id, params, str(kind) if kind else None)
    return ok(Messages.FEEDS, page_out(items, params, total))


@router.post("/feeds/{feed_id}/open", summary="Open one feed (audited with the reason)")
def open_feed(customer_id: int, feed_id: uuid.UUID, body: OpenFeedBody, request: Request,
              actor: CurrentUser = Depends(can_decrypt_feeds), session: Session = Depends(get_session)):
    return ok(Messages.FEED_OPENED, service.open_feed(session, request.app.state.feed_root_key, actor, customer_id,
                                                      feed_id, body.reason))
