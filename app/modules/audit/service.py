"""Write and read the staff audit trail. Never pass a password, a code, a secret or a token in `detail`."""
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.enums import AuditAction
from app.core.pagination import PageParams
from app.modules.audit.models import AuditEvent
from app.modules.auth.models import StaffUser
from app.modules.customers.models import Customer

# Keys never written to an audit detail, whatever the caller passes.
_SECRET_KEYS = {"password", "code", "secret", "token", "challenge", "temporaryPassword"}


def record(session: Session, action: AuditAction, actor_id: int | None, *, customer_id: int | None = None,
           detail: dict | None = None, ip_address: str | None = None) -> None:
    clean = {key: value for key, value in (detail or {}).items() if key not in _SECRET_KEYS}
    session.add(AuditEvent(action=str(action), actor_id=actor_id, customer_id=customer_id, detail=clean,
                           ip_address=ip_address))
    session.flush()


def list_events(session: Session, params: PageParams, customer_id: int | None = None,
                action: str | None = None) -> tuple[list[dict], int]:
    query = (select(AuditEvent, StaffUser.name, Customer.name)
             .outerjoin(StaffUser, StaffUser.id == AuditEvent.actor_id)
             .outerjoin(Customer, Customer.id == AuditEvent.customer_id))
    count = select(func.count()).select_from(AuditEvent)
    if customer_id is not None:
        query, count = query.where(AuditEvent.customer_id == customer_id), count.where(
            AuditEvent.customer_id == customer_id)
    if action:
        query, count = query.where(AuditEvent.action == action), count.where(AuditEvent.action == action)
    rows = session.execute(query.order_by(AuditEvent.id.desc()).offset(params.offset).limit(params.page_size)).all()
    items = [{"id": event.id, "at": event.created_at, "action": event.action,
              "actor": {"id": event.actor_id, "name": actor_name} if event.actor_id else None,
              "customerId": event.customer_id, "customerName": customer_name, "detail": event.detail}
             for event, actor_name, customer_name in rows]
    return items, session.scalar(count)
