"""Staff sign-in in two steps (ADR-003): the password opens a short-lived challenge, the authenticator code ends it
with a session. Sessions use rotating refresh tokens, as in ADPI (ADPI ADR-002)."""
import hashlib
import logging
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.core.enums import AuditAction, ChallengeKind, SessionEndReason, SignInRefusal, SystemRole
from app.core.errors import BadRequestError, ServiceUnavailableError, UnauthorizedError
from app.core.messages import Messages
from app.core.permissions import effective_permissions
from app.core.security import create_access_token
from app.database.base import utcnow
from app.database.connection import session_scope
from app.modules.audit import service as audit
from app.modules.auth import repository as auth_repo
from app.modules.auth.models import AuthSession, SignInChallenge, StaffUser
from app.modules.auth.password_policy import check_password, password_problem
from app.modules.roles import repository as roles_repo
from app.modules.auth.totp import SecretBox, TotpKeyError, matching_step, new_secret, provisioning_uri

log = logging.getLogger("cms")

LOCKOUT_THRESHOLD = 5          # wrong passwords or codes in a row before sign-in pauses
LOCKOUT_FIRST_MINUTES = 1
LOCKOUT_MAX_MINUTES = 30
MAX_WRONG_CODES_PER_CHALLENGE = 5

_hasher = PasswordHasher()     # argon2id, the library's recommended parameters
_DUMMY_HASH = _hasher.hash("timing-equaliser")   # so an unknown email takes as long as a wrong password


@dataclass(frozen=True)
class ClientInfo:
    user_agent: str | None
    ip_address: str | None


@dataclass(frozen=True)
class StartedChallenge:
    token: str
    kind: ChallengeKind
    expires_in: int
    enrollment: dict | None       # {secret, otpauthUri} on first sign-in


@dataclass(frozen=True)
class IssuedSession:
    access_token: str
    refresh_token: str
    refresh_expires_at: datetime
    user: StaffUser


def hash_password(plain: str) -> str:
    return _hasher.hash(plain)


def password_matches(user: StaffUser | None, plain: str) -> bool:
    try:
        return _hasher.verify(user.password_hash if user else _DUMMY_HASH, plain) and user is not None
    except (VerificationError, InvalidHashError):
        return False


def lockout_minutes(failures_in_a_row: int) -> int | None:
    """None before LOCKOUT_THRESHOLD failures, then 1 minute, doubling each time, up to LOCKOUT_MAX_MINUTES."""
    if failures_in_a_row < LOCKOUT_THRESHOLD:
        return None
    return min(LOCKOUT_FIRST_MINUTES * 2 ** min(failures_in_a_row - LOCKOUT_THRESHOLD, 5), LOCKOUT_MAX_MINUTES)


def _aware(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _is_locked(user: StaffUser, now: datetime) -> bool:
    return user.locked_until is not None and _aware(user.locked_until) > now


def _count_failure(session: Session, user: StaffUser, refusal: SignInRefusal, email: str, now: datetime,
                   ip: str | None) -> None:
    """Audit a refused step and, for a wrong password or code, count it towards the lockout."""
    audit.record(session, AuditAction.SIGN_IN_FAILED, user.id if user else None,
                 detail={"email": email.strip().lower(), "reason": str(refusal)}, ip_address=ip)
    if user is None or refusal not in (SignInRefusal.WRONG_PASSWORD, SignInRefusal.WRONG_CODE):
        return
    failures = auth_repo.count_failed_login(session, user.id)
    minutes = lockout_minutes(failures)
    if minutes:
        auth_repo.lock_user_until(session, user.id, now + timedelta(minutes=minutes))
        audit.record(session, AuditAction.ACCOUNT_LOCKED, user.id,
                     detail={"failuresInARow": failures, "minutes": minutes}, ip_address=ip)
        log.warning("Sign-in locked for %s minutes after %s failures: staff %s", minutes, failures, user.id)


# ---------- step 1: the password ----------

def start_sign_in(session: Session, factory: sessionmaker, email: str, password: str, settings: Settings,
                  box: SecretBox, client: ClientInfo) -> StartedChallenge:
    """Check the password and open a challenge for the code. The same 401 whatever went wrong (unknown email, wrong
    password, locked or inactive), and the password is always hashed, so neither the answer nor its time tells."""
    user = auth_repo.get_user_by_email(session, email)
    matches = password_matches(user, password)
    now = utcnow()
    if user is None:
        refusal = SignInRefusal.UNKNOWN_EMAIL
    elif _is_locked(user, now):
        refusal = SignInRefusal.LOCKED
    elif not matches:
        refusal = SignInRefusal.WRONG_PASSWORD
    elif not user.is_active:
        refusal = SignInRefusal.INACTIVE
    else:
        if _hasher.check_needs_rehash(user.password_hash):     # hashing parameters were raised
            user.password_hash = hash_password(password)
        return _open_challenge(session, user, settings, box, now)
    with session_scope(factory) as own:     # this request fails: the refusal needs a transaction of its own
        _count_failure(own, own.get(StaffUser, user.id) if user else None, refusal, email, now, client.ip_address)
    raise UnauthorizedError(Messages.INVALID_CREDENTIALS)


def _open_challenge(session: Session, user: StaffUser, settings: Settings, box: SecretBox,
                    now: datetime) -> StartedChallenge:
    auth_repo.end_open_challenges(session, user.id, now)
    token = secrets.token_urlsafe(32)
    enrolling = user.totp_secret_encrypted is None
    pending = new_secret() if enrolling else None
    auth_repo.add_challenge(session, SignInChallenge(
        token_hash=_hash_token(token), user_id=user.id,
        kind=ChallengeKind.ENROLL if enrolling else ChallengeKind.TOTP,
        pending_secret_encrypted=box.seal(pending) if pending else None,
        expires_at=now + timedelta(seconds=settings.sign_in_challenge_seconds)))
    enrollment = ({"secret": pending, "otpauthUri": provisioning_uri(pending, user.email, settings.totp_issuer)}
                  if pending else None)
    return StartedChallenge(token, ChallengeKind.ENROLL if enrolling else ChallengeKind.TOTP,
                            settings.sign_in_challenge_seconds, enrollment)


# ---------- step 2: the authenticator code ----------

def finish_sign_in(session: Session, token: str, code: str, settings: Settings, box: SecretBox,
                   client: ClientInfo) -> IssuedSession:
    """Check the code against the challenge's user (or the secret being enrolled) and start the session.

    A wrong code is counted (lockout, and the challenge is burned after MAX_WRONG_CODES_PER_CHALLENGE) and that
    count is committed before the 401, since the request then fails."""
    now = utcnow()
    challenge = auth_repo.get_challenge_for_update(session, _hash_token(token))
    if challenge is None or challenge.used_at is not None or _aware(challenge.expires_at) <= now:
        raise UnauthorizedError(Messages.CHALLENGE_ENDED)
    user = auth_repo.get_user(session, challenge.user_id)
    if user is None or not user.is_active or _is_locked(user, now):
        challenge.used_at = now
        session.commit()
        raise UnauthorizedError(Messages.CHALLENGE_ENDED)
    enrolling = challenge.kind == ChallengeKind.ENROLL
    sealed = challenge.pending_secret_encrypted if enrolling else user.totp_secret_encrypted
    if sealed is None:                       # 2FA was reset after this challenge opened
        challenge.used_at = now
        session.commit()
        raise UnauthorizedError(Messages.CHALLENGE_ENDED)
    try:
        secret = box.open(sealed)
    except TotpKeyError as exc:              # TOTP_ENCRYPTION_KEY changed or the stored secret was altered
        log.error("Staff %s: the authenticator secret does not open with the key in use", user.id)
        raise ServiceUnavailableError(Messages.TOTP_KEY_UNUSABLE) from exc
    step = matching_step(secret, code.strip(), now, None if enrolling else user.totp_last_step)
    if step is None:
        challenge.wrong_codes += 1
        if challenge.wrong_codes >= MAX_WRONG_CODES_PER_CHALLENGE:
            challenge.used_at = now
        _count_failure(session, user, SignInRefusal.WRONG_CODE, user.email, now, client.ip_address)
        session.commit()
        raise UnauthorizedError(Messages.TOTP_WRONG)
    challenge.used_at = now
    if enrolling:
        user.totp_secret_encrypted, user.totp_enabled_at = sealed, now
        audit.record(session, AuditAction.TOTP_ENROLLED, user.id, ip_address=client.ip_address)
    user.totp_last_step = step
    user.failed_login_count, user.locked_until, user.last_sign_in_at = 0, None, now
    audit.record(session, AuditAction.SIGN_IN_SUCCEEDED, user.id, ip_address=client.ip_address)
    return start_session(session, user, settings, client)


# ---------- sessions ----------

def _new_session(session: Session, user: StaffUser, family_id: str, expires_at: datetime,
                 client: ClientInfo) -> tuple[AuthSession, str]:
    refresh_token = secrets.token_urlsafe(32)
    auth_session = auth_repo.add_auth_session(session, AuthSession(
        id=uuid.uuid4().hex, user_id=user.id, family_id=family_id, token_hash=_hash_token(refresh_token),
        expires_at=expires_at, user_agent=(client.user_agent or "")[:255] or None, ip_address=client.ip_address))
    return auth_session, refresh_token


def _issue(user: StaffUser, auth_session: AuthSession, refresh_token: str, settings: Settings) -> IssuedSession:
    access_token = create_access_token(
        user_id=user.id, session_id=auth_session.id, token_version=user.token_version,
        secret=settings.jwt_secret, algorithm=settings.jwt_algorithm,
        expires_in_minutes=settings.access_token_minutes)
    return IssuedSession(access_token, refresh_token, _aware(auth_session.expires_at), user)


def start_session(session: Session, user: StaffUser, settings: Settings, client: ClientInfo) -> IssuedSession:
    expires_at = utcnow() + timedelta(days=settings.auth_session_days)
    auth_session, refresh_token = _new_session(session, user, uuid.uuid4().hex, expires_at, client)
    return _issue(user, auth_session, refresh_token, settings)


def refresh_session(session: Session, factory: sessionmaker, refresh_token: str | None, settings: Settings,
                    client: ClientInfo) -> IssuedSession:
    """Swap a refresh token for a new one (rotation). A token used again after the grace period was copied: the
    whole sign-in is revoked and audited."""
    if not refresh_token:
        raise UnauthorizedError(Messages.LOGIN_REQUIRED)
    now = utcnow()
    current = auth_repo.get_auth_session_by_hash(session, _hash_token(refresh_token))
    if current is None or current.revoked_at is not None or _aware(current.expires_at) <= now:
        raise UnauthorizedError(Messages.SESSION_ENDED)
    if current.rotated_at is not None:
        if now - _aware(current.rotated_at) > timedelta(seconds=settings.refresh_grace_seconds):
            _revoke_on_its_own(factory, current, SessionEndReason.REUSE_DETECTED, client)
        raise UnauthorizedError(Messages.SESSION_ENDED)
    user = auth_repo.get_user(session, current.user_id)
    if user is None or not user.is_active:
        _revoke_on_its_own(factory, current, SessionEndReason.USER_INACTIVE, client)
        raise UnauthorizedError(Messages.SESSION_ENDED)
    successor, new_token = _new_session(session, user, current.family_id, _aware(current.expires_at), client)
    if not auth_repo.mark_rotated(session, current.id, successor.id, now):
        raise UnauthorizedError(Messages.SESSION_ENDED)
    return _issue(user, successor, new_token, settings)


def _revoke_on_its_own(factory: sessionmaker, auth_session: AuthSession, reason: SessionEndReason,
                       client: ClientInfo) -> None:
    with session_scope(factory) as own:
        revoked = auth_repo.revoke_family(own, auth_session.family_id, reason, utcnow())
        if revoked and reason == SessionEndReason.REUSE_DETECTED:
            audit.record(own, AuditAction.SESSION_REUSE_DETECTED, auth_session.user_id,
                         detail={"family": auth_session.family_id}, ip_address=client.ip_address)
            log.warning("Refresh token reused: sign-in %s of staff %s revoked", auth_session.family_id,
                        auth_session.user_id)


def end_session(session: Session, refresh_token: str | None) -> int | None:
    """Sign out: revoke this sign-in. Never refused; returns the staff id when the token was known."""
    if not refresh_token:
        return None
    current = auth_repo.get_auth_session_by_hash(session, _hash_token(refresh_token))
    if current is None:
        return None
    auth_repo.revoke_family(session, current.family_id, SessionEndReason.SIGNED_OUT, utcnow())
    return current.user_id


def change_password(session: Session, user_id: int, current: str, new: str, settings: Settings,
                    client: ClientInfo) -> IssuedSession:
    """Every other session ends; this device gets a fresh one. A wrong current password is 400, not 401, so the
    browser does not take it for an expired token."""
    user = auth_repo.get_user(session, user_id)
    if not password_matches(user, current):
        raise BadRequestError(Messages.CURRENT_PASSWORD_WRONG)
    if new == current:
        raise BadRequestError(Messages.PASSWORD_UNCHANGED)
    check_password(new, user.email)
    user.password_hash = hash_password(new)
    user.must_change_password = False
    user.token_version += 1
    auth_repo.revoke_user_sessions(session, user.id, SessionEndReason.PASSWORD_CHANGED, utcnow())
    audit.record(session, AuditAction.PASSWORD_CHANGED, user.id, ip_address=client.ip_address)
    return start_session(session, user, settings, client)


def user_to_dict(user: StaffUser) -> dict:
    """`permissions` only shows or hides screens; the API checks each request itself."""
    return {"id": user.id, "email": user.email, "name": user.name, "roleId": user.role_id, "role": user.role.key,
            "roleLabel": user.role.name, "permissions": sorted(effective_permissions(user.role.permissions or [])),
            "mustChangePassword": user.must_change_password, "totpEnabled": user.totp_enabled_at is not None,
            "lastSignInAt": user.last_sign_in_at}


def ensure_admin(session: Session, settings: Settings) -> None:
    """Keep the system roles in step with the code (ADR-007), then create the first Super Admin from ADMIN_EMAIL / ADMIN_PASSWORD when no staff has that email. The password is
    temporary (changed at first sign-in) and 2FA is set up at first sign-in. An existing account is never changed."""
    roles_repo.ensure_system_roles(session)       # before anything else: every staff member needs a role
    if not settings.admin_email or not settings.admin_password:
        log.warning("ADMIN_EMAIL / ADMIN_PASSWORD not set: no Super Admin was created")
        return
    if auth_repo.get_user_by_email(session, settings.admin_email):
        return
    problem = password_problem(settings.admin_password, settings.admin_email)
    if problem:
        raise RuntimeError(f"ADMIN_PASSWORD cannot be used: {problem}")
    auth_repo.add_user(session, StaffUser(
        email=settings.admin_email.strip().lower(), name=settings.admin_name,
        password_hash=hash_password(settings.admin_password),
        role_id=roles_repo.get_role_by_key(session, SystemRole.SUPER_ADMIN).id, is_active=True,
        must_change_password=True))
    log.info("Super Admin created for %s", settings.admin_email)
