"""Access tokens, the sign-in check on every request, and permission checks (ADR-003)."""
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.deps import get_session
from app.core.errors import ForbiddenError, UnauthorizedError
from app.core.messages import Messages
from app.core.permissions import ALL, Permission, effective_permissions
from app.modules.auth.repository import get_active_session_with_user

# Not "vividnexus-cms": that issuer signs licenses with another key and algorithm, and must never be confused.
TOKEN_ISSUER = "vividnexus-cms-auth"
TOKEN_AUDIENCE = "vividnexus-cms-api"
# No role or permissions in the token (ADR-007): they are read from the database on every request, and any change
# to them raises the token version ("ver"), so an older token dies.
_REQUIRED_CLAIMS = ("sub", "sid", "ver", "iss", "aud", "jti", "iat", "exp")

# The only signed-in routes a staff member with a temporary password may call, until they pick their own.
# Exact paths a staff member who must change the password may still call.
PASSWORD_CHANGE_PATHS = frozenset({"/api/v1/auth/me", "/api/v1/auth/change-password"})

bearer = HTTPBearer(auto_error=False)


def create_access_token(*, user_id: int, session_id: str, token_version: int, secret: str,
                        algorithm: str, expires_in_minutes: int) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": str(user_id), "sid": session_id, "ver": token_version,
                       "iss": TOKEN_ISSUER, "aud": TOKEN_AUDIENCE, "jti": uuid.uuid4().hex, "iat": now,
                       "exp": now + timedelta(minutes=expires_in_minutes)}, secret, algorithm=algorithm)


@dataclass(frozen=True)
class CurrentUser:
    user_id: int
    role_id: int
    role_priority: int                   # lower is more senior
    role_grants: tuple[str, ...]         # as stored on the role: catalogue keys, or "*" for Super Admin
    session_id: str
    ip_address: str | None = None

    @property
    def permissions(self) -> frozenset[str]:
        return effective_permissions(self.role_grants)

    @property
    def holds_all(self) -> bool:
        return ALL in self.role_grants

    def can(self, permission: str) -> bool:
        return permission in self.permissions


def _decode(token: str, secret: str, algorithm: str) -> dict:
    try:
        return jwt.decode(token, secret, algorithms=[algorithm], issuer=TOKEN_ISSUER, audience=TOKEN_AUDIENCE,
                          options={"require": list(_REQUIRED_CLAIMS)})
    except jwt.PyJWTError as exc:
        raise UnauthorizedError(Messages.TOKEN_INVALID) from exc


def current_user(request: Request, creds: HTTPAuthorizationCredentials | None = Depends(bearer),
                 session: Session = Depends(get_session)) -> CurrentUser:
    """The signed-in staff member. A valid signature is not enough: the account must be active, the session open,
    and the token issued after the last password, 2FA, role or status change."""
    if creds is None:
        raise UnauthorizedError(Messages.LOGIN_REQUIRED)
    settings = request.app.state.settings
    claims = _decode(creds.credentials, settings.jwt_secret, settings.jwt_algorithm)
    found = get_active_session_with_user(session, str(claims["sid"]), datetime.now(timezone.utc))
    if found is None:
        raise UnauthorizedError(Messages.TOKEN_INVALID)
    auth_session, user = found
    if str(user.id) != str(claims["sub"]) or not user.is_active or user.token_version != claims["ver"]:
        raise UnauthorizedError(Messages.TOKEN_INVALID)
    if user.must_change_password and request.url.path.rstrip("/") not in PASSWORD_CHANGE_PATHS:
        raise ForbiddenError(Messages.PASSWORD_CHANGE_REQUIRED)
    return CurrentUser(user_id=user.id, role_id=user.role_id, role_priority=user.role.priority,
                       role_grants=tuple(user.role.permissions or ()), session_id=auth_session.id,
                       ip_address=request.client.host if request.client else None)


def signed_in_user(user: CurrentUser = Depends(current_user)) -> CurrentUser:
    """Default deny: app/main.py puts this on every router that is not public, so a route that forgot its permission
    still refuses a caller without a valid sign-in."""
    return user


def require_permission(permission: Permission):
    """Route dependency: the role must hold `permission`, else 403. Carries `.permission` for
    tests/test_permissions.py."""
    def _check(user: CurrentUser = Depends(current_user)) -> CurrentUser:
        if not user.can(permission):
            raise ForbiddenError(Messages.PERMISSION_DENIED)
        return user
    _check.permission = permission
    return _check


can_view_customers = require_permission(Permission.CUSTOMERS_VIEW)
can_manage_customers = require_permission(Permission.CUSTOMERS_MANAGE)
can_view_licenses = require_permission(Permission.LICENSES_VIEW)
can_issue_licenses = require_permission(Permission.LICENSES_ISSUE)
can_view_installs = require_permission(Permission.INSTALLS_VIEW)
can_create_enrollment = require_permission(Permission.ENROLLMENT_CREATE)
can_revoke_installs = require_permission(Permission.INSTALLS_REVOKE)
can_view_feeds = require_permission(Permission.FEEDS_VIEW)
can_decrypt_feeds = require_permission(Permission.FEEDS_DECRYPT)
can_view_staff = require_permission(Permission.STAFF_VIEW)
can_manage_staff = require_permission(Permission.STAFF_MANAGE)
can_view_roles = require_permission(Permission.ROLES_VIEW)
can_manage_roles = require_permission(Permission.ROLES_MANAGE)
can_assign_roles = require_permission(Permission.USERS_ASSIGN)
can_view_audit = require_permission(Permission.AUDIT_VIEW)
