"""Staff accounts: create with a role and a temporary password, activate or deactivate, reset the password or the
two-step sign-in, change the role. Each change keeps the access rules of ADR-007 (app/modules/roles/service.py), ends
the person's sessions where it should, and is audited."""
import secrets

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.enums import AuditAction, SessionEndReason, SystemRole
from app.core.errors import BadRequestError, ConflictError, NotFoundError
from app.core.messages import Messages
from app.core.pagination import PageParams
from app.core.security import CurrentUser
from app.database.base import utcnow
from app.modules.audit import service as audit
from app.modules.auth import repository as auth_repo
from app.modules.auth.models import StaffUser
from app.modules.auth.service import hash_password
from app.modules.roles import service as roles


def staff_out(user: StaffUser) -> dict:
    return {"id": user.id, "email": user.email, "name": user.name, "roleId": user.role_id, "role": user.role.key,
            "roleLabel": user.role.name, "isActive": user.is_active,
            "totpEnabled": user.totp_enabled_at is not None, "mustChangePassword": user.must_change_password,
            "lastSignInAt": user.last_sign_in_at, "createdAt": user.created_at}


def temporary_password() -> str:
    """About 96 random bits; passes the password policy. Shown once, changed at first sign-in."""
    return secrets.token_urlsafe(16)


def _get(session: Session, user_id: int) -> StaffUser:
    user = auth_repo.get_user(session, user_id)
    if user is None:
        raise NotFoundError(Messages.STAFF_NOT_FOUND)
    return user


def _not_self(actor: CurrentUser, user_id: int) -> None:
    if actor.user_id == user_id:
        raise BadRequestError(Messages.STAFF_NOT_YOURSELF)


def _end_sessions(session: Session, user: StaffUser) -> None:
    user.token_version += 1
    now = utcnow()
    auth_repo.revoke_user_sessions(session, user.id, SessionEndReason.ADMIN_RESET, now)
    auth_repo.end_open_challenges(session, user.id, now)


def list_staff(session: Session, params: PageParams) -> tuple[list[dict], int]:
    rows, total = auth_repo.list_staff(session, params.offset, params.page_size)
    return [staff_out(user) for user in rows], total


def _get_manageable(session: Session, actor: CurrentUser, user_id: int) -> StaffUser:
    user = _get(session, user_id)
    roles.check_may_manage_person(actor, user)
    return user


def create(session: Session, actor: CurrentUser, email: str, name: str, role_id: int, current_password: str) -> dict:
    roles.confirm_password(session, actor, current_password)
    role = roles.role_for_new_staff(session, actor, role_id)
    email = email.strip().lower()
    if auth_repo.get_user_by_email(session, email):
        raise ConflictError(Messages.STAFF_EMAIL_TAKEN)
    password = temporary_password()
    user = StaffUser(email=email, name=name.strip(), password_hash=hash_password(password), role_id=role.id,
                     role=role, is_active=True, must_change_password=True)
    try:
        auth_repo.add_user(session, user)
    except IntegrityError as exc:
        raise ConflictError(Messages.STAFF_EMAIL_TAKEN) from exc
    audit.record(session, AuditAction.STAFF_CREATED, actor.user_id, detail={"staffId": user.id, "email": email, "role": role.name},
                 ip_address=actor.ip_address)
    return {"user": staff_out(user), "temporaryPassword": password}


def update(session: Session, actor: CurrentUser, user_id: int, name: str | None, is_active: bool | None) -> dict:
    if name is None and is_active is None:
        raise BadRequestError(Messages.NOTHING_TO_CHANGE)
    user = _get_manageable(session, actor, user_id)
    before = {"name": user.name, "isActive": user.is_active}
    if name is not None:
        user.name = name.strip()
    if is_active is not None and is_active != user.is_active:
        _not_self(actor, user_id)
        if (not is_active and user.role.key == SystemRole.SUPER_ADMIN
                and auth_repo.count_active_super_admins(session) <= 1):
            raise ConflictError(Messages.STAFF_LAST_ADMIN)
        user.is_active = is_active
        _end_sessions(session, user)
    audit.record(session, AuditAction.STAFF_UPDATED, actor.user_id,
                 detail={"staffId": user.id, "before": before, "after": {"name": user.name,
                                                                         "isActive": user.is_active}},
                 ip_address=actor.ip_address)
    return staff_out(user)


def reset_password(session: Session, actor: CurrentUser, user_id: int) -> dict:
    _not_self(actor, user_id)
    user = _get_manageable(session, actor, user_id)
    password = temporary_password()
    user.password_hash, user.must_change_password = hash_password(password), True
    user.failed_login_count, user.locked_until = 0, None
    _end_sessions(session, user)
    audit.record(session, AuditAction.STAFF_PASSWORD_RESET, actor.user_id, detail={"staffId": user.id},
                 ip_address=actor.ip_address)
    return {"temporaryPassword": password}


def reset_2fa(session: Session, actor: CurrentUser, user_id: int) -> dict:
    """For a lost phone: they set up their authenticator again at next sign-in (after the password)."""
    _not_self(actor, user_id)
    user = _get_manageable(session, actor, user_id)
    user.totp_secret_encrypted, user.totp_enabled_at, user.totp_last_step = None, None, None
    _end_sessions(session, user)
    audit.record(session, AuditAction.STAFF_2FA_RESET, actor.user_id, detail={"staffId": user.id},
                 ip_address=actor.ip_address)
    return staff_out(user)


def change_role(session: Session, actor: CurrentUser, user_id: int, role_id: int, current_password: str) -> dict:
    return staff_out(roles.assign_role(session, actor, user_id, role_id, current_password))
