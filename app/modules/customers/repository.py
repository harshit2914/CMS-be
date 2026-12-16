"""Customers: all reads and writes."""
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.modules.customers.models import Customer


def get(session: Session, customer_id: int, *, for_update: bool = False) -> Customer | None:
    query = select(Customer).where(Customer.id == customer_id)
    return session.scalars(query.with_for_update() if for_update else query).first()


def get_by_name_key(session: Session, name_key: str) -> Customer | None:
    return session.scalars(select(Customer).where(Customer.name_key == name_key)).first()


def add(session: Session, customer: Customer) -> Customer:
    session.add(customer)
    session.flush()
    return customer


def list_page(session: Session, offset: int, limit: int, q: str | None,
              status: str | None) -> tuple[list[Customer], int]:
    """One page by name. `q` matches anywhere in the name, case ignored (a bound parameter, never SQL text)."""
    where = []
    if q:
        escaped = q.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        where.append(Customer.name_key.like(f"%{escaped}%", escape="\\"))
    if status:
        where.append(Customer.status == status)
    total = session.scalar(select(func.count()).select_from(Customer).where(*where))
    rows = session.scalars(select(Customer).where(*where).order_by(Customer.name_key).offset(offset).limit(limit))
    return list(rows), total
