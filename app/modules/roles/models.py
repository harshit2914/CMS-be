"""Staff roles (ADR-007): a named set of permission keys. System roles are seeded and keep their key; roles added
by Super Admins have none."""
from sqlalchemy import JSON, BigInteger, Boolean, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base


class StaffRole(Base):
    __tablename__ = "staff_role"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    key: Mapped[str | None] = mapped_column(String(30), unique=True)       # SystemRole for system roles, else null
    name: Mapped[str] = mapped_column(String(50), unique=True)
    description: Mapped[str | None] = mapped_column(String(200))
    permissions: Mapped[list[str]] = mapped_column(JSON, default=list)      # catalogue keys, or ["*"] (Super Admin)
    priority: Mapped[int] = mapped_column(Integer)                          # lower is more senior
    is_system: Mapped[bool] = mapped_column(Boolean, default=False)
    # use_alter: staff_user also points here (role_id), so these two keys are added after both tables exist.
    created_by: Mapped[int | None] = mapped_column(ForeignKey("staff_user.id", ondelete="SET NULL", use_alter=True,
                                                              name="fk_staff_role_created_by"))
    updated_by: Mapped[int | None] = mapped_column(ForeignKey("staff_user.id", ondelete="SET NULL", use_alter=True,
                                                              name="fk_staff_role_updated_by"))
