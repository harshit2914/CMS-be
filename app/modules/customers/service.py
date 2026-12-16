"""Customers: create, edit, list (ADR-001). The customer row is the tenant: its `id` scopes every tenant table."""
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.enums import AuditAction
from app.core.errors import BadRequestError, ConflictError, NotFoundError
from app.core.messages import Messages
from app.core.pagination import PageParams
from app.core.security import CurrentUser
from app.modules.audit import service as audit
from app.modules.customers import repository as repo
from app.modules.customers.models import Customer

EDITABLE = ("name", "industry", "syncIntervalDays", "status")
_COLUMNS = {"name": "name", "industry": "industry", "syncIntervalDays": "sync_interval_days", "status": "status"}


def name_key(name: str) -> str:
    return " ".join(name.split()).lower()


def customer_out(customer: Customer) -> dict:
    return {"id": customer.id, "customerId": str(customer.public_id), "name": customer.name,
            "industry": customer.industry, "status": customer.status,
            "syncIntervalDays": customer.sync_interval_days, "currentLicense": customer.current_license,
            "install": customer.install_summary, "feeds": customer.feed_summary,
            "createdAt": customer.created_at, "updatedAt": customer.updated_at}


def get_or_404(session: Session, customer_id: int, *, for_update: bool = False) -> Customer:
    customer = repo.get(session, customer_id, for_update=for_update)
    if customer is None:
        raise NotFoundError(Messages.CUSTOMER_NOT_FOUND)
    return customer


def _ensure_name_free(session: Session, key: str, except_id: int | None = None) -> None:
    existing = repo.get_by_name_key(session, key)
    if existing is not None and existing.id != except_id:
        raise ConflictError(Messages.CUSTOMER_NAME_TAKEN)


def _flush(session: Session) -> None:
    """Two requests may pass the name check at once; the unique index decides, as a 409."""
    try:
        session.flush()
    except IntegrityError as exc:
        raise ConflictError(Messages.CUSTOMER_NAME_TAKEN) from exc


def create(session: Session, actor: CurrentUser, name: str, industry: str | None, sync_interval_days: int) -> dict:
    clean = " ".join(name.split())
    _ensure_name_free(session, name_key(clean))
    customer = repo.add(session, Customer(name=clean, name_key=name_key(clean), industry=industry,
                                          sync_interval_days=sync_interval_days, created_by=actor.user_id))
    audit.record(session, AuditAction.CUSTOMER_CREATED, actor.user_id, customer_id=customer.id,
                 detail={"name": clean, "customerId": str(customer.public_id)}, ip_address=actor.ip_address)
    return customer_out(customer)


def update(session: Session, actor: CurrentUser, customer_id: int, changes: dict) -> dict:
    changes = {key: value for key, value in changes.items() if key in EDITABLE}
    if not changes:
        raise BadRequestError(Messages.NOTHING_TO_CHANGE)
    customer = get_or_404(session, customer_id, for_update=True)
    if "name" in changes:
        changes["name"] = " ".join(changes["name"].split())
        _ensure_name_free(session, name_key(changes["name"]), except_id=customer.id)
        customer.name_key = name_key(changes["name"])
    before = {key: getattr(customer, _COLUMNS[key]) for key in changes}
    for key, value in changes.items():
        setattr(customer, _COLUMNS[key], value)
    _flush(session)
    audit.record(session, AuditAction.CUSTOMER_UPDATED, actor.user_id, customer_id=customer.id,
                 detail={"before": before, "after": changes}, ip_address=actor.ip_address)
    return customer_out(customer)


def list_customers(session: Session, params: PageParams, q: str | None, status: str | None) -> tuple[list, int]:
    rows, total = repo.list_page(session, params.offset, params.page_size, q, status)
    return [customer_out(customer) for customer in rows], total
