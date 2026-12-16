"""Audit log (audit:read)."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.deps import get_session
from app.core.enums import AuditAction
from app.core.messages import Messages
from app.core.pagination import PageParams, page_out, page_params
from app.core.responses import ok
from app.core.security import CurrentUser, can_view_audit
from app.modules.audit import service

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("", summary="Audit events, newest first")
def list_events(params: PageParams = Depends(page_params), customerId: int | None = Query(None, ge=1),  # noqa: N803
                action: AuditAction | None = None, _: CurrentUser = Depends(can_view_audit),
                session: Session = Depends(get_session)):
    items, total = service.list_events(session, params, customerId, str(action) if action else None)
    return ok(Messages.AUDIT, page_out(items, params, total))
