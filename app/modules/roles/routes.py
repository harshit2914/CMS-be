"""Roles and the permission catalogue (ADR-007). Changes ask for the current password again."""
from http import HTTPStatus

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.core.deps import get_session
from app.core.messages import Messages
from app.core.rate_limit import limiter
from app.core.responses import ok
from app.core.security import CurrentUser, can_manage_roles, can_view_roles
from app.modules.roles import service

router = APIRouter(prefix="/access", tags=["access"])

ACCESS_CHANGE_LIMIT = "10/minute"     # per client IP: each change checks a password


class CreateRoleBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=50)
    description: str | None = Field(default=None, max_length=200)
    permissions: list[str] = Field(min_length=1, max_length=50)
    currentPassword: str = Field(min_length=1, max_length=256)


class UpdateRoleBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=2, max_length=50)
    description: str | None = Field(default=None, max_length=200)
    permissions: list[str] | None = Field(default=None, min_length=1, max_length=50)
    currentPassword: str = Field(min_length=1, max_length=256)


class ConfirmBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    currentPassword: str = Field(min_length=1, max_length=256)


@router.get("/catalogue", summary="Every permission a role can hold")
def get_catalogue(_: CurrentUser = Depends(can_view_roles)):
    return ok(Messages.CATALOGUE, service.catalogue())


@router.get("/roles", summary="Roles, most senior first, with how many staff hold each")
def list_roles(_: CurrentUser = Depends(can_view_roles), session: Session = Depends(get_session)):
    return ok(Messages.ROLES, service.list_roles(session))


@router.get("/roles/{role_id}", summary="One role")
def get_role(role_id: int, _: CurrentUser = Depends(can_view_roles), session: Session = Depends(get_session)):
    return ok(Messages.ROLE, service.get_role(session, role_id))


@router.post("/roles", status_code=HTTPStatus.CREATED, summary="Create a role")
@limiter.limit(ACCESS_CHANGE_LIMIT)
def create_role(body: CreateRoleBody, request: Request, actor: CurrentUser = Depends(can_manage_roles),
                session: Session = Depends(get_session)):
    return ok(Messages.ROLE_CREATED, service.create_role(session, actor, body.name, body.description,
                                                         body.permissions, body.currentPassword))


@router.patch("/roles/{role_id}", summary="Rename a role or change its permissions")
@limiter.limit(ACCESS_CHANGE_LIMIT)
def update_role(role_id: int, body: UpdateRoleBody, request: Request, actor: CurrentUser = Depends(can_manage_roles),
                session: Session = Depends(get_session)):
    changes = body.model_dump(exclude_unset=True, exclude={"currentPassword"})
    changes = {key: value for key, value in changes.items() if value is not None or key == "description"}
    return ok(Messages.ROLE_UPDATED, service.update_role(session, actor, role_id, changes, body.currentPassword))


@router.post("/roles/{role_id}/delete", summary="Delete a role nobody holds")
@limiter.limit(ACCESS_CHANGE_LIMIT)
def delete_role(role_id: int, body: ConfirmBody, request: Request, actor: CurrentUser = Depends(can_manage_roles),
                session: Session = Depends(get_session)):
    service.delete_role(session, actor, role_id, body.currentPassword)
    return ok(Messages.ROLE_DELETED, None)
