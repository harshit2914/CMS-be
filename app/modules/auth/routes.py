"""Sign-in (password, then authenticator code), refresh, sign-out, current user, change password (ADR-003).

The access token goes in the response body and lives in browser memory. The refresh token goes only in the `cms_rt`
cookie (HttpOnly, SameSite=Strict, path /api/v1/auth), so page scripts never see it."""
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.deps import get_session
from app.core.enums import AuditAction
from app.core.errors import ForbiddenError
from app.core.messages import Messages
from app.core.rate_limit import limiter
from app.core.responses import ok
from app.core.security import CurrentUser, current_user
from app.modules.audit import service as audit
from app.modules.auth import repository as auth_repo
from app.modules.auth.service import (
    ClientInfo,
    IssuedSession,
    change_password,
    end_session,
    finish_sign_in,
    refresh_session,
    start_sign_in,
    user_to_dict,
)

public_router = APIRouter(prefix="/auth", tags=["auth"])
router = APIRouter(prefix="/auth", tags=["auth"])

REFRESH_COOKIE = "cms_rt"
REFRESH_COOKIE_PATH = "/api/v1/auth"
CSRF_HEADER = "X-Requested-With"
CSRF_HEADER_VALUE = "vividnexus-cms"
LOGIN_LIMIT = "5/minute"            # per client IP
TOTP_LIMIT = "10/minute"
CHANGE_PASSWORD_LIMIT = "5/minute"
SESSION_LIMIT = "30/minute"         # refresh and sign-out, per client IP


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254, pattern=r"^[^@\s]+@[^@\s]+$")
    password: str = Field(min_length=1, max_length=128)


class TotpRequest(BaseModel):
    challenge: str = Field(min_length=20, max_length=100)
    code: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")


class ChangePasswordRequest(BaseModel):
    currentPassword: str = Field(min_length=1, max_length=128)
    newPassword: str = Field(min_length=1, max_length=128)


def client_info(request: Request) -> ClientInfo:
    return ClientInfo(user_agent=request.headers.get("user-agent"),
                      ip_address=request.client.host if request.client else None)


def _require_same_origin(request: Request) -> None:
    """CSRF guard for the cookie routes: an allowed Origin, and a header a plain HTML form cannot send."""
    if (request.headers.get("origin") not in request.app.state.settings.allowed_origins
            or request.headers.get(CSRF_HEADER) != CSRF_HEADER_VALUE):
        raise ForbiddenError(Messages.REQUEST_ORIGIN_REFUSED)


def _set_refresh_cookie(request: Request, response: Response, issued: IssuedSession) -> None:
    max_age = int((issued.refresh_expires_at - datetime.now(timezone.utc)).total_seconds())
    response.set_cookie(key=REFRESH_COOKIE, value=issued.refresh_token, max_age=max(max_age, 0),
                        path=REFRESH_COOKIE_PATH, httponly=True, samesite="strict",
                        secure=request.app.state.settings.auth_cookie_secure)


def _session_body(request: Request, issued: IssuedSession) -> dict:
    return {"accessToken": issued.access_token, "expiresIn": request.app.state.settings.access_token_minutes * 60,
            "user": user_to_dict(issued.user)}


@public_router.post("/login")
@limiter.limit(LOGIN_LIMIT)
def login(body: LoginRequest, request: Request, session: Session = Depends(get_session)):
    """Step 1: the password. Gives a challenge for the authenticator code, never a session."""
    started = start_sign_in(session, request.app.state.session_factory, body.email, body.password,
                            request.app.state.settings, request.app.state.secret_box, client_info(request))
    return ok(Messages.ENROLL_TOTP if started.enrollment else Messages.PASSWORD_ACCEPTED,
              {"step": str(started.kind), "challenge": started.token, "expiresIn": started.expires_in,
               "enrollment": started.enrollment})


@public_router.post("/totp")
@limiter.limit(TOTP_LIMIT)
def totp(body: TotpRequest, request: Request, response: Response, session: Session = Depends(get_session)):
    """Step 2: the authenticator code (also confirms enrollment on first sign-in). Starts the session."""
    issued = finish_sign_in(session, body.challenge, body.code, request.app.state.settings,
                            request.app.state.secret_box, client_info(request))
    _set_refresh_cookie(request, response, issued)
    return ok(Messages.LOGIN_SUCCESS, _session_body(request, issued))


@public_router.post("/refresh")
@limiter.limit(SESSION_LIMIT)
def refresh(request: Request, response: Response, session: Session = Depends(get_session)):
    _require_same_origin(request)
    issued = refresh_session(session, request.app.state.session_factory, request.cookies.get(REFRESH_COOKIE),
                             request.app.state.settings, client_info(request))
    _set_refresh_cookie(request, response, issued)
    return ok(Messages.TOKEN_REFRESHED, _session_body(request, issued))


@public_router.post("/logout")
@limiter.limit(SESSION_LIMIT)
def logout(request: Request, response: Response, session: Session = Depends(get_session)):
    """Never refused for an unknown or missing cookie."""
    _require_same_origin(request)
    user_id = end_session(session, request.cookies.get(REFRESH_COOKIE))
    if user_id:
        audit.record(session, AuditAction.SIGNED_OUT, user_id, ip_address=client_info(request).ip_address)
    response.delete_cookie(key=REFRESH_COOKIE, path=REFRESH_COOKIE_PATH, httponly=True, samesite="strict",
                           secure=request.app.state.settings.auth_cookie_secure)
    return ok(Messages.LOGOUT_SUCCESS, None)


@router.get("/me")
def me(user: CurrentUser = Depends(current_user), session: Session = Depends(get_session)):
    return ok(Messages.CURRENT_USER, user_to_dict(auth_repo.get_user(session, user.user_id)))


@router.post("/change-password")
@limiter.limit(CHANGE_PASSWORD_LIMIT)
def change_own_password(body: ChangePasswordRequest, request: Request, response: Response,
                        user: CurrentUser = Depends(current_user), session: Session = Depends(get_session)):
    issued = change_password(session, user.user_id, body.currentPassword, body.newPassword,
                             request.app.state.settings, client_info(request))
    _set_refresh_cookie(request, response, issued)
    return ok(Messages.PASSWORD_CHANGED, _session_body(request, issued))
