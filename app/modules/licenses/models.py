"""Issued licenses: a tenant table, under the row-level security policy (ADR-001, ADR-004)."""
import uuid
from datetime import datetime

from sqlalchemy import JSON, BigInteger, Boolean, CheckConstraint, DateTime, ForeignKey, Integer, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base


class License(Base):
    __tablename__ = "license"
    __table_args__ = (
        CheckConstraint("grace_days BETWEEN 0 AND 90", name="ck_license_grace_days"),
        CheckConstraint("seats BETWEEN 1 AND 10000", name="ck_license_seats"),
        CheckConstraint("valid_until > issued_at", name="ck_license_dates"),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    customer_id: Mapped[int] = mapped_column(ForeignKey("customer.id", ondelete="RESTRICT"), index=True)
    license_id: Mapped[uuid.UUID] = mapped_column(Uuid, unique=True, default=uuid.uuid4)     # `jti` in the token
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    valid_until: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    grace_days: Mapped[int] = mapped_column(Integer)
    seats: Mapped[int] = mapped_column(Integer)
    systems: Mapped[list] = mapped_column(JSON)
    note: Mapped[str | None] = mapped_column(String(500))
    # The signed token as given to the customer, for downloading again. Not a secret of ours: it only grants what
    # its claims say, and only to the install whose customer id it names.
    token: Mapped[str] = mapped_column(Text)
    issued_by: Mapped[int | None] = mapped_column(ForeignKey("staff_user.id", ondelete="SET NULL"))
    # True: the token carries `leaseDays` and ADPI must check in for a lease (ADR-006). False: offline license.
    requires_check_in: Mapped[bool] = mapped_column(Boolean)
