"""Roles and role assignment (ADR-007). The access rules live here, so every route that changes access goes through
them:

1. No escalation: a role may only hold permissions its editor holds; nobody grants "*".
2. No self-change: nobody changes their own role or edits the role they hold.
3. Seniority: a staff member manages only roles and people less senior than their own role (Super Admin: all).
4. Last Super Admin: the last active Super Admin keeps the role.
5. System roles keep their name and cannot be deleted; the Super Admin role never changes.
6. A role still held cannot be deleted.
7. Every change ends the affected people's tokens and is audited with before and after.
8. Each change asks for the actor's current password again (re-authentication).
"""
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.enums import AuditAction, SessionEndReason, SystemRole
from app.core.errors import BadRequestError, ConflictError, ForbiddenError, NotFoundError
from app.core.messages import Messages
from app.core.permissions import ALL, CATALOGUE, CUSTOM_ROLE_PRIORITY, Permission
from app.core.security import CurrentUser
from app.database.base import utcnow
from app.modules.audit import service as audit
from app.modules.auth import repository as auth_repo
from app.modules.auth.models import StaffUser
from app.modules.auth.service import password_matches
from app.modules.roles import repository as repo
from app.modules.roles.models import StaffRole


# ---------- output ----------

def role_out(role: StaffRole, holders: int | None = None) -> dict:
    out = {"id": role.id, "key": role.key, "name": role.name, "description": role.description,
           "permissions": sorted(role.permissions or []), "priority": role.priority, "isSystem": role.is_system,
           "isLocked": role.key == SystemRole.SUPER_ADMIN}
    if holders is not None:
        out["staffCount"] = holders
    return out


def catalogue() -> list[dict]:
    return [{"key": str(entry.key), "label": entry.label, "group": entry.group, "description": entry.description}
            for entry in CATALOGUE]


def list_roles(session: Session) -> list[dict]:
    return [role_out(role, count) for role, count in repo.list_roles_with_counts(session)]


def get_or_404(session: Session, role_id: int) -> StaffRole:
    role = repo.get_role(session, role_id)
    if role is None:
        raise NotFoundError(Messages.ROLE_NOT_FOUND)
    return role


def get_role(session: Session, role_id: int) -> dict:
    role = get_or_404(session, role_id)
    return role_out(role, repo.count_holders(session, role.id))


# ---------- rules ----------

def confirm_password(session: Session, actor: CurrentUser, current_password: str) -> None:
    """Re-authentication before any access change: a session left open on someone's desk is not enough."""
    if not password_matches(auth_repo.get_user(session, actor.user_id), current_password):
        raise BadRequestError(Messages.CURRENT_PASSWORD_WRONG)


def _clean_permissions(actor: CurrentUser, permissions: list[str]) -> list[str]:
    """Known catalogue keys only, each held by the actor. "*" is never granted: it belongs to Super Admin alone."""
    wanted = sorted(set(permissions))
    if ALL in wanted:
        raise ForbiddenError(Messages.ROLE_GRANT_DENIED)
    known = {str(key) for key in Permission}
    for key in wanted:
        if key not in known:
            raise BadRequestError(Messages.ROLE_UNKNOWN_PERMISSION.format(key=key))
    if not set(wanted) <= actor.permissions:
        raise ForbiddenError(Messages.ROLE_GRANT_DENIED)
    return wanted


def _junior(actor: CurrentUser, role: StaffRole) -> None:
    """The role must rank below the actor's own (Super Admin manages every role)."""
    if not actor.holds_all and role.priority <= actor.role_priority:
        raise ForbiddenError(Messages.ROLE_TOO_SENIOR)


def check_may_manage_person(actor: CurrentUser, user: StaffUser) -> None:
    """Used by every staff change: deactivate, reset password or 2FA, change role."""
    _junior(actor, user.role)


def _may_give(actor: CurrentUser, role: StaffRole) -> None:
    """Giving a role is granting its permissions: the actor needs the assign permission, the role must be less senior,
    and hold nothing the actor lacks. Only Super Admin gives Super Admin."""
    if not actor.can(Permission.USERS_ASSIGN):
        raise ForbiddenError(Messages.ROLE_ASSIGN_DENIED)
    if actor.holds_all:
        return
    _junior(actor, role)
    if ALL in (role.permissions or []) or not set(role.permissions or []) <= actor.permissions:
        raise ForbiddenError(Messages.ROLE_GRANT_DENIED)


def _end_sessions(session: Session, user_ids: list[int]) -> None:
    now = utcnow()
    for user_id in user_ids:
        auth_repo.revoke_user_sessions(session, user_id, SessionEndReason.ADMIN_RESET, now)
        auth_repo.end_open_challenges(session, user_id, now)


def _editable(actor: CurrentUser, role: StaffRole) -> None:
    if role.key == SystemRole.SUPER_ADMIN:
        raise ConflictError(Messages.ROLE_SUPER_ADMIN_LOCKED)
    if role.id == actor.role_id:
        raise ForbiddenError(Messages.ROLE_OWN)
    _junior(actor, role)


def _name_free(session: Session, name: str, role_id: int | None = None) -> None:
    found = repo.get_role_by_name(session, name)
    if found is not None and found.id != role_id:
        raise ConflictError(Messages.ROLE_NAME_TAKEN)


def _snapshot(role: StaffRole) -> dict:
    return {"name": role.name, "description": role.description, "permissions": sorted(role.permissions or [])}


# ---------- roles ----------

def create_role(session: Session, actor: CurrentUser, name: str, description: str | None, permissions: list[str],
                current_password: str) -> dict:
    confirm_password(session, actor, current_password)
    name = name.strip()
    _name_free(session, name)
    role = StaffRole(name=name, description=(description or "").strip() or None,
                     permissions=_clean_permissions(actor, permissions), priority=CUSTOM_ROLE_PRIORITY,
                     is_system=False, created_by=actor.user_id, updated_by=actor.user_id)
    try:
        repo.add_role(session, role)
    except IntegrityError as exc:
        raise ConflictError(Messages.ROLE_NAME_TAKEN) from exc
    audit.record(session, AuditAction.ROLE_CREATED, actor.user_id,
                 detail={"roleId": role.id, "after": _snapshot(role)}, ip_address=actor.ip_address)
    return role_out(role, 0)


def update_role(session: Session, actor: CurrentUser, role_id: int, changes: dict, current_password: str) -> dict:
    """`changes` holds only what was sent: name, description, permissions."""
    if not changes:
        raise BadRequestError(Messages.NOTHING_TO_CHANGE)
    confirm_password(session, actor, current_password)
    role = get_or_404(session, role_id)
    _editable(actor, role)
    before = _snapshot(role)
    if "name" in changes and changes["name"].strip() != role.name:
        if role.is_system:
            raise ConflictError(Messages.ROLE_SYSTEM_LOCKED)
        _name_free(session, changes["name"], role.id)
        role.name = changes["name"].strip()
    if "description" in changes:
        role.description = (changes["description"] or "").strip() or None
    if "permissions" in changes:
        role.permissions = _clean_permissions(actor, changes["permissions"])
    role.updated_by = actor.user_id
    if before["permissions"] != sorted(role.permissions):
        _end_sessions(session, repo.end_holders_tokens(session, role.id))
    audit.record(session, AuditAction.ROLE_UPDATED, actor.user_id,
                 detail={"roleId": role.id, "before": before, "after": _snapshot(role)}, ip_address=actor.ip_address)
    return role_out(role, repo.count_holders(session, role.id))


def delete_role(session: Session, actor: CurrentUser, role_id: int, current_password: str) -> None:
    confirm_password(session, actor, current_password)
    role = get_or_404(session, role_id)
    _editable(actor, role)
    if role.is_system:
        raise ConflictError(Messages.ROLE_SYSTEM_LOCKED)
    holders = repo.count_holders(session, role.id)
    if holders:
        raise ConflictError(Messages.ROLE_IN_USE.format(count=holders))
    before = _snapshot(role)
    repo.delete_role(session, role)
    audit.record(session, AuditAction.ROLE_DELETED, actor.user_id, detail={"roleId": role_id, "before": before},
                 ip_address=actor.ip_address)


# ---------- giving roles ----------

def role_for_new_staff(session: Session, actor: CurrentUser, role_id: int) -> StaffRole:
    """The role a new staff member starts with, checked like any role change."""
    role = get_or_404(session, role_id)
    _may_give(actor, role)
    return role


def assign_role(session: Session, actor: CurrentUser, user_id: int, role_id: int, current_password: str) -> StaffUser:
    confirm_password(session, actor, current_password)
    if actor.user_id == user_id:
        raise ForbiddenError(Messages.ROLE_OWN)
    user = auth_repo.get_user(session, user_id)
    if user is None:
        raise NotFoundError(Messages.STAFF_NOT_FOUND)
    check_may_manage_person(actor, user)
    role = get_or_404(session, role_id)
    _may_give(actor, role)
    if role.id == user.role_id:
        return user
    was = user.role
    if (was.key == SystemRole.SUPER_ADMIN and user.is_active
            and auth_repo.count_active_super_admins(session) <= 1):
        raise ConflictError(Messages.STAFF_LAST_ADMIN)
    user.role_id, user.role = role.id, role
    user.token_version += 1
    _end_sessions(session, [user.id])
    audit.record(session, AuditAction.STAFF_ROLE_CHANGED, actor.user_id,
                 detail={"staffId": user.id, "before": {"roleId": was.id, "role": was.name},
                         "after": {"roleId": role.id, "role": role.name}}, ip_address=actor.ip_address)
    return user
