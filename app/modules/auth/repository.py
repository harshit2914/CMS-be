"""Auth: all reads and writes for staff accounts, sign-in sessions and challenges."""
from datetime import datetime

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.enums import SystemRole
from app.database.base import utcnow
from app.modules.auth.models import AuthSession, SignInChallenge, StaffUser
from app.modules.roles.models import StaffRole


def get_user(session: Session, user_id: int) -> StaffUser | None:
    return session.get(StaffUser, user_id)


def get_user_by_email(session: Session, email: str) -> StaffUser | None:
    return session.scalars(select(StaffUser).where(StaffUser.email == email.strip().lower())).first()


def add_user(session: Session, user: StaffUser) -> StaffUser:
    session.add(user)
    session.flush()
    return user


def list_staff(session: Session, offset: int, limit: int) -> tuple[list[StaffUser], int]:
    """One page of staff, by email, and how many there are."""
    total = session.scalar(select(func.count()).select_from(StaffUser))
    rows = session.scalars(select(StaffUser).order_by(StaffUser.email).offset(offset).limit(limit)).all()
    return list(rows), total


def count_active_super_admins(session: Session) -> int:
    """Locks the active Super Admin rows until the transaction ends, so two admins deactivating each other at once
    cannot both pass the "keep one" check: the second waits and counts again."""
    ids = session.scalars(select(StaffUser.id).join(StaffRole, StaffRole.id == StaffUser.role_id)
                          .where(StaffRole.key == SystemRole.SUPER_ADMIN, StaffUser.is_active.is_(True))
                          .with_for_update(of=StaffUser)).all()
    return len(ids)


def revoke_user_sessions(session: Session, user_id: int, reason: str, now: datetime,
                         keep_family: str | None = None) -> int:
    """End every open session of a user, except one sign-in when keep_family is given."""
    query = update(AuthSession).where(AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None))
    if keep_family:
        query = query.where(AuthSession.family_id != keep_family)
    return session.execute(query.values(revoked_at=now, revoked_reason=reason, updated_at=now)).rowcount


def count_failed_login(session: Session, user_id: int) -> int:
    """Add one to the user's wrong passwords in a row, in the database (safe when attempts run at once)."""
    session.execute(update(StaffUser).where(StaffUser.id == user_id)
                    .values(failed_login_count=StaffUser.failed_login_count + 1, updated_at=utcnow()))
    return session.scalars(select(StaffUser.failed_login_count).where(StaffUser.id == user_id)).one()


def lock_user_until(session: Session, user_id: int, until: datetime) -> None:
    session.execute(update(StaffUser).where(StaffUser.id == user_id).values(locked_until=until, updated_at=utcnow()))


def add_auth_session(session: Session, auth_session: AuthSession) -> AuthSession:
    session.add(auth_session)
    session.flush()
    return auth_session


def get_auth_session_by_hash(session: Session, token_hash: str) -> AuthSession | None:
    return session.scalars(select(AuthSession).where(AuthSession.token_hash == token_hash)).first()


def get_active_session_with_user(session: Session, session_id: str, now: datetime) -> tuple[AuthSession, StaffUser] | None:
    """The session and its user when the session is neither revoked nor expired. A rotated session still counts:
    access tokens issued from it stay valid until they expire."""
    row = session.execute(
        select(AuthSession, StaffUser).join(StaffUser, StaffUser.id == AuthSession.user_id)
        .where(AuthSession.id == session_id, AuthSession.revoked_at.is_(None), AuthSession.expires_at > now)
    ).first()
    return (row[0], row[1]) if row else None


def mark_rotated(session: Session, session_id: str, replaced_by: str, now: datetime) -> bool:
    """Mark the session rotated, only if no other request did first. False when it lost that race."""
    result = session.execute(
        update(AuthSession)
        .where(AuthSession.id == session_id, AuthSession.rotated_at.is_(None), AuthSession.revoked_at.is_(None))
        .values(rotated_at=now, replaced_by=replaced_by, updated_at=now))
    return result.rowcount == 1


def revoke_family(session: Session, family_id: str, reason: str, now: datetime) -> int:
    """End every session of one sign-in. Returns how many were still open."""
    result = session.execute(
        update(AuthSession)
        .where(AuthSession.family_id == family_id, AuthSession.revoked_at.is_(None))
        .values(revoked_at=now, revoked_reason=reason, updated_at=now))
    return result.rowcount


def add_challenge(session: Session, challenge: SignInChallenge) -> SignInChallenge:
    session.add(challenge)
    session.flush()
    return challenge


def get_challenge_for_update(session: Session, token_hash: str) -> SignInChallenge | None:
    """The challenge, locked for this transaction, so two codes sent at once cannot both use it."""
    return session.scalars(select(SignInChallenge).where(SignInChallenge.token_hash == token_hash)
                           .with_for_update()).first()


def end_open_challenges(session: Session, user_id: int, now: datetime) -> None:
    """A new sign-in attempt or a reset ends the user's earlier unfinished ones."""
    session.execute(update(SignInChallenge).where(SignInChallenge.user_id == user_id,
                                                  SignInChallenge.used_at.is_(None))
                    .values(used_at=now, updated_at=now))
