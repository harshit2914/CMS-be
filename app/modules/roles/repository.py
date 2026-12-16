"""Roles: all reads and writes for staff roles."""
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.enums import SystemRole
from app.core.permissions import SYSTEM_ROLES
from app.database.base import utcnow
from app.modules.auth.models import StaffUser
from app.modules.roles.models import StaffRole


def get_role(session: Session, role_id: int) -> StaffRole | None:
    return session.get(StaffRole, role_id)


def get_role_by_key(session: Session, key: str) -> StaffRole | None:
    return session.scalars(select(StaffRole).where(StaffRole.key == key)).first()


def get_role_by_name(session: Session, name: str) -> StaffRole | None:
    return session.scalars(select(StaffRole).where(func.lower(StaffRole.name) == name.strip().lower())).first()


def list_roles_with_counts(session: Session) -> list[tuple[StaffRole, int]]:
    """Every role, most senior first, with how many staff hold it."""
    counts = (select(StaffUser.role_id, func.count().label("n")).group_by(StaffUser.role_id).subquery())
    rows = session.execute(select(StaffRole, func.coalesce(counts.c.n, 0))
                           .outerjoin(counts, counts.c.role_id == StaffRole.id)
                           .order_by(StaffRole.priority, StaffRole.name)).all()
    return [(role, count) for role, count in rows]


def count_holders(session: Session, role_id: int) -> int:
    return session.scalar(select(func.count()).select_from(StaffUser).where(StaffUser.role_id == role_id))


def add_role(session: Session, role: StaffRole) -> StaffRole:
    session.add(role)
    session.flush()
    return role


def delete_role(session: Session, role: StaffRole) -> None:
    session.delete(role)
    session.flush()


def end_holders_tokens(session: Session, role_id: int) -> list[int]:
    """Raise the token version of everyone holding the role, so their next request reads the new permissions from a
    fresh sign-in. Returns their ids."""
    ids = list(session.scalars(select(StaffUser.id).where(StaffUser.role_id == role_id)).all())
    if ids:
        session.execute(update(StaffUser).where(StaffUser.id.in_(ids))
                        .values(token_version=StaffUser.token_version + 1, updated_at=utcnow()))
    return ids


def ensure_system_roles(session: Session) -> None:
    """Add any missing system role, and keep each one's name, rank and description in step with the code. Permissions
    of the editable system roles are left as Super Admins set them; Super Admin always holds everything."""
    for spec in SYSTEM_ROLES:
        role = get_role_by_key(session, spec.key)
        if role is None:
            session.add(StaffRole(key=str(spec.key), name=spec.name, description=spec.description,
                                  priority=spec.priority, permissions=[str(p) for p in spec.permissions],
                                  is_system=True))
            continue
        role.name, role.description, role.priority, role.is_system = spec.name, spec.description, spec.priority, True
        if spec.key == SystemRole.SUPER_ADMIN:
            role.permissions = [str(p) for p in spec.permissions]
    session.flush()
