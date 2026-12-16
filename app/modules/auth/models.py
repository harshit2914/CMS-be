"""Staff accounts, sign-in sessions and the two-step sign-in challenge (ADR-003)."""
from datetime import datetime

from sqlalchemy import BigInteger, Boolean, CheckConstraint, DateTime, ForeignKey, Integer, String, Text, false
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import ChallengeKind
from app.database.base import Base
from app.modules.roles.models import StaffRole


def _in(column: str, values) -> str:
    return f"{column} IN ({', '.join(repr(str(v)) for v in values)})"


class StaffUser(Base):
    """A VividNexus or MoonDive person who signs in to the CMS. Passwords only as argon2id hashes; the
    authenticator secret only encrypted (Fernet, TOTP_ENCRYPTION_KEY)."""
    __tablename__ = "staff_user"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True)                    # stored lower-case
    name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(String(255))
    # One role per staff member (ADR-007). RESTRICT: a role still held cannot be deleted.
    role_id: Mapped[int] = mapped_column(ForeignKey("staff_role.id", ondelete="RESTRICT"), index=True)
    role: Mapped[StaffRole] = relationship(lazy="joined", foreign_keys=[role_id])
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    # In every access token ("ver"): raised when the password, 2FA, role or status changes, so older tokens die.
    token_version: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    totp_secret_encrypted: Mapped[str | None] = mapped_column(Text)                 # null until enrolled
    totp_enabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Last 30-second step a code was accepted for: the same code cannot be used twice (replay).
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger)
    last_sign_in_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AuthSession(Base):
    """One refresh token, stored only as its SHA-256 hash. Rotated on every refresh; a rotated token used again
    revokes its whole family (one sign-in). Same design as ADPI's ADR-002."""
    __tablename__ = "auth_session"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)                    # "sid" in access tokens
    user_id: Mapped[int] = mapped_column(ForeignKey("staff_user.id", ondelete="CASCADE"), index=True)
    family_id: Mapped[str] = mapped_column(String(32), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    replaced_by: Mapped[str | None] = mapped_column(String(32))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_reason: Mapped[str | None] = mapped_column(String(30))
    user_agent: Mapped[str | None] = mapped_column(String(255))
    ip_address: Mapped[str | None] = mapped_column(String(45))


class SignInChallenge(Base):
    """The step between a correct password and the authenticator code. The browser holds an opaque random token;
    only its hash is stored. Single use, short-lived, and burned after a few wrong codes."""
    __tablename__ = "sign_in_challenge"
    __table_args__ = (CheckConstraint(_in("kind", ChallengeKind), name="ck_sign_in_challenge_kind"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("staff_user.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(10))
    # Enrollment only: the new secret, encrypted, until the first code proves the app has it.
    pending_secret_encrypted: Mapped[str | None] = mapped_column(Text)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    wrong_codes: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
