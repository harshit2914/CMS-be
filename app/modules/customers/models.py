"""Customers: the tenants of the CMS (ADR-001). The registry itself is not a tenant table: staff list across it."""
import uuid
from datetime import datetime

from sqlalchemy import JSON, BigInteger, CheckConstraint, ForeignKey, Integer, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.core.enums import CustomerStatus
from app.database.base import Base


class Customer(Base):
    __tablename__ = "customer"
    __table_args__ = (
        CheckConstraint(f"status IN ({', '.join(repr(str(s)) for s in CustomerStatus)})", name="ck_customer_status"),
        CheckConstraint("sync_interval_days BETWEEN 1 AND 365", name="ck_customer_sync_interval"),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    # The id inside every license (`sub`). Random, so it tells nothing about other customers; ADPI pins it at the
    # first install.
    public_id: Mapped[uuid.UUID] = mapped_column(Uuid, unique=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(120))
    # Lower-cased name: unique, so "Acme" and "acme " are the same customer.
    name_key: Mapped[str] = mapped_column(String(120), unique=True)
    industry: Mapped[str | None] = mapped_column(String(120))
    status: Mapped[str] = mapped_column(String(20), default=CustomerStatus.ACTIVE, index=True)
    # How often this customer's ADPI sends its feeds (plan: every 30 days by default, set per customer).
    sync_interval_days: Mapped[int] = mapped_column(Integer, default=30)
    # The license in force, copied here when one is issued. Denormalized on purpose: licenses sit behind the tenant
    # policy, and the customer list (across tenants) must show each one's license without lifting that policy.
    current_license: Mapped[dict | None] = mapped_column(JSON)
    # The linked install and the latest feed, copied here for the same reason (ADR-005): {installId, enrolledAt,
    # adpiVersion, lastFeedAt} and {lastFeedAt, nextDueAt, usage}.
    install_summary: Mapped[dict | None] = mapped_column(JSON)
    feed_summary: Mapped[dict | None] = mapped_column(JSON)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("staff_user.id", ondelete="SET NULL"))

    @property
    def current_valid_until(self) -> datetime | None:
        value = (self.current_license or {}).get("validUntil")
        return datetime.fromisoformat(value) if value else None
