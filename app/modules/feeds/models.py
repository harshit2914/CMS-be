"""Customer feed keys, linked ADPI installs, enrollment codes and received feeds: all tenant tables under row-level
security (ADR-001, ADR-005)."""
import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base


class CustomerKey(Base):
    """The customer's X25519 feed key. One per customer; the private half only wrapped by the root key."""
    __tablename__ = "customer_key"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    customer_id: Mapped[int] = mapped_column(ForeignKey("customer.id", ondelete="RESTRICT"), unique=True)
    public_key: Mapped[str] = mapped_column(String(64))           # base64 of the 32 raw bytes
    key_id: Mapped[str] = mapped_column(String(16))               # envelope `keyId`
    wrapped_private_key: Mapped[str] = mapped_column(Text)
    root_key_id: Mapped[str] = mapped_column(String(16))          # which root key wrapped it (rotation)


class Install(Base):
    """An ADPI install linked to its customer by an enrollment code. Its Ed25519 key signs every feed."""
    __tablename__ = "install"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    customer_id: Mapped[int] = mapped_column(ForeignKey("customer.id", ondelete="RESTRICT"), index=True)
    install_id: Mapped[uuid.UUID] = mapped_column(Uuid, unique=True, default=uuid.uuid4)
    public_key: Mapped[str] = mapped_column(String(64))
    adpi_version: Mapped[str | None] = mapped_column(String(40))
    enrolled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    enrolled_ip: Mapped[str | None] = mapped_column(String(45))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_feed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # The latest accepted check-in and the lease it got (ADR-006). lease_status is enums.LeaseStatus; kept to audit
    # only a change, not every hourly check-in.
    last_check_in_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lease_status: Mapped[str | None] = mapped_column(String(12))
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class EnrollmentCode(Base):
    """A one-time code that links an install. Only its hash is stored."""
    __tablename__ = "enrollment_code"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    customer_id: Mapped[int] = mapped_column(ForeignKey("customer.id", ondelete="RESTRICT"), index=True)
    code_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[int | None] = mapped_column(ForeignKey("staff_user.id", ondelete="SET NULL"))


class Feed(Base):
    """One envelope as received, never opened on the way in. `usage` is the plain, signed billing counts."""
    __tablename__ = "feed"
    __table_args__ = (
        UniqueConstraint("customer_id", "feed_id", name="uq_feed_customer_feed"),   # a repeat is per tenant only
        Index("ix_feed_customer_received", "customer_id", "received_at"),          # the customer's feed list
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    customer_id: Mapped[int] = mapped_column(ForeignKey("customer.id", ondelete="RESTRICT"), index=True)
    feed_id: Mapped[uuid.UUID] = mapped_column(Uuid)                # unique per customer (__table_args__)
    install_id: Mapped[int] = mapped_column(ForeignKey("install.id", ondelete="RESTRICT"), index=True)
    kind: Mapped[str] = mapped_column(String(30), index=True)
    schema_version: Mapped[int] = mapped_column(Integer)
    source_created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    size_bytes: Mapped[int] = mapped_column(Integer)
    usage: Mapped[dict] = mapped_column(JSON)
    header: Mapped[dict] = mapped_column(JSON)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    signature: Mapped[str] = mapped_column(String(100))
