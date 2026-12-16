"""Staff accounts (ADR-003, ADR-007). Creating staff and changing a role ask for the current password again."""
from http import HTTPStatus

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.core.deps import get_session
from app.core.messages import Messages
from app.core.pagination import PageParams, page_out, page_params
from app.core.rate_limit import limiter
from app.core.responses import ok
from app.core.security import CurrentUser, can_assign_roles, can_manage_staff, can_view_staff
from app.modules.staff import service

router = APIRouter(prefix="/staff", tags=["staff"])

_EMAIL = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
STAFF_ACCESS_LIMIT = "10/minute"      # per client IP: each call checks a password


class CreateStaffBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=254, pattern=_EMAIL)
    name: str = Field(min_length=1, max_length=120)
    roleId: int = Field(ge=1)
    currentPassword: str = Field(min_length=1, max_length=256)


class ChangeRoleBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    roleId: int = Field(ge=1)
    currentPassword: str = Field(min_length=1, max_length=256)


class UpdateStaffBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=120)
    isActive: bool | None = None


@router.get("", summary="List staff")
def list_staff(params: PageParams = Depends(page_params), _: CurrentUser = Depends(can_view_staff),
               session: Session = Depends(get_session)):
    items, total = service.list_staff(session, params)
    return ok(Messages.STAFF, page_out(items, params, total))


@router.post("", status_code=HTTPStatus.CREATED, summary="Create a staff account with a role")
@limiter.limit(STAFF_ACCESS_LIMIT)
def create_staff(body: CreateStaffBody, request: Request, actor: CurrentUser = Depends(can_manage_staff),
                 session: Session = Depends(get_session)):
    return ok(Messages.STAFF_CREATED, service.create(session, actor, body.email, body.name, body.roleId,
                                                     body.currentPassword))


@router.put("/{user_id}/role", summary="Give a staff member another role")
@limiter.limit(STAFF_ACCESS_LIMIT)
def change_role(user_id: int, body: ChangeRoleBody, request: Request, actor: CurrentUser = Depends(can_assign_roles),
                session: Session = Depends(get_session)):
    return ok(Messages.STAFF_ROLE_CHANGED, service.change_role(session, actor, user_id, body.roleId,
                                                              body.currentPassword))


@router.patch("/{user_id}", summary="Rename, activate or deactivate")
def update_staff(user_id: int, body: UpdateStaffBody, actor: CurrentUser = Depends(can_manage_staff),
                 session: Session = Depends(get_session)):
    return ok(Messages.STAFF_UPDATED, service.update(session, actor, user_id, body.name, body.isActive))


@router.post("/{user_id}/reset-password", summary="New temporary password")
def reset_password(user_id: int, actor: CurrentUser = Depends(can_manage_staff),
                   session: Session = Depends(get_session)):
    return ok(Messages.STAFF_PASSWORD_RESET, service.reset_password(session, actor, user_id))


@router.post("/{user_id}/reset-2fa", summary="Set up the authenticator again at next sign-in")
def reset_2fa(user_id: int, actor: CurrentUser = Depends(can_manage_staff), session: Session = Depends(get_session)):
    return ok(Messages.STAFF_2FA_RESET, service.reset_2fa(session, actor, user_id))
