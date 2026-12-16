"""Issue and list licenses (ADR-004). Licenses are tenant rows: every read and write runs inside the customer's
row-level security scope (ADR-001), and also names the customer explicitly."""
import re
import uuid
from datetime import date, datetime, time, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.enums import SYSTEM_TYPES, AuditAction, CustomerStatus
from app.core.errors import ConflictError, NotFoundError, ServiceUnavailableError, UnprocessableError
from app.core.messages import Messages
from app.core.pagination import PageParams
from app.core.security import CurrentUser
from app.database.base import utcnow
from app.database.tenant import scope_to_customer
from app.modules.audit import service as audit
from app.modules.auth.models import StaffUser
from app.modules.customers import service as customers
from app.modules.customers.models import Customer
from app.modules.feeds import service as feeds
from app.modules.feeds.vault import RootKey
from app.modules.licenses.models import License
from app.modules.licenses.signer import LicenseSigner

MAX_YEARS = 3
MAX_GRACE_DAYS = 90
MAX_SEATS = 10_000


def options() -> dict:
    return {"systemTypes": list(SYSTEM_TYPES), "maxGraceDays": MAX_GRACE_DAYS, "maxSeats": MAX_SEATS,
            "maxYears": MAX_YEARS}


def _end_of_day(day: date) -> datetime:
    return datetime.combine(day, time(23, 59, 59), tzinfo=timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def file_name(customer_name: str, valid_until: datetime) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", customer_name.lower()).strip("-") or "customer"
    return f"{slug[:60]}-{valid_until.date().isoformat()}.lic"


def _checked_systems(systems: list[str]) -> list[str]:
    cleaned = [system.strip().lower() for system in systems]
    for system in cleaned:
        if system not in SYSTEM_TYPES:
            raise UnprocessableError(Messages.LICENSE_SYSTEM_UNKNOWN.format(system=system))
    if len(set(cleaned)) != len(cleaned):
        raise UnprocessableError(Messages.LICENSE_SYSTEMS_REPEATED)
    return cleaned


def _checked_end(customer: Customer, valid_until_day: date, now: datetime) -> datetime:
    today = now.date()
    if valid_until_day <= today:
        raise UnprocessableError(Messages.LICENSE_END_IN_PAST)
    if valid_until_day > today + timedelta(days=365 * MAX_YEARS + 1):
        raise UnprocessableError(Messages.LICENSE_END_TOO_FAR.format(years=MAX_YEARS))
    valid_until = _end_of_day(valid_until_day)
    current = customer.current_valid_until
    if current is not None and valid_until < current:
        # ADPI refuses a license that ends before the one installed (ADPI ADR-006).
        raise ConflictError(Messages.LICENSE_ENDS_BEFORE_CURRENT.format(current=current.date().isoformat()))
    return valid_until


def license_out(row: License, issued_by_name: str | None, current_id: str | None) -> dict:
    return {"licenseId": str(row.license_id), "issuedAt": row.issued_at, "validUntil": row.valid_until,
            "graceDays": row.grace_days, "seats": row.seats, "systems": row.systems, "note": row.note,
            "issuedBy": {"id": row.issued_by, "name": issued_by_name} if row.issued_by else None,
            "isCurrent": str(row.license_id) == current_id, "requiresCheckIn": row.requires_check_in}


def issue(session: Session, signer: LicenseSigner | None, root: RootKey | None, actor: CurrentUser, customer_id: int,
          *, valid_until: date, grace_days: int, seats: int, systems: list[str], note: str | None,
          lease_days: int | None) -> dict:
    """`lease_days` None: an offline license without the `leaseDays` claim, which ADPI runs as before (ADR-006)."""
    if signer is None:
        raise ServiceUnavailableError(Messages.SIGNING_KEY_MISSING)
    customer = customers.get_or_404(session, customer_id, for_update=True)   # one issue at a time per customer
    if customer.status != CustomerStatus.ACTIVE:
        raise ConflictError(Messages.LICENSE_CUSTOMER_SUSPENDED)
    now = utcnow().replace(microsecond=0)
    end = _checked_end(customer, valid_until, now)
    systems = _checked_systems(systems)
    feed_key = feeds.ensure_customer_key(session, root, customer)     # ADR-005: ADPI locks feeds with it
    license_id = uuid.uuid4()
    claims = {"sub": str(customer.public_id), "jti": str(license_id), "iat": int(now.timestamp()),
              "exp": int(end.timestamp()), "customerName": customer.name, "graceDays": grace_days,
              "seats": seats, "systems": systems, "feedKey": feeds.feed_key_claim(feed_key)}
    if lease_days is not None:
        claims["leaseDays"] = lease_days
    token = signer.sign(claims)
    scope_to_customer(session, customer.id)
    row = License(customer_id=customer.id, license_id=license_id, issued_at=now, valid_until=end,
                  grace_days=grace_days, seats=seats, systems=systems, note=note, token=token,
                  issued_by=actor.user_id, requires_check_in=lease_days is not None)
    session.add(row)
    customer.current_license = {"licenseId": str(license_id), "issuedAt": _iso(now), "validUntil": _iso(end),
                                "graceDays": grace_days, "seats": seats, "systems": systems}
    session.flush()
    audit.record(session, AuditAction.LICENSE_ISSUED, actor.user_id, customer_id=customer.id,
                 detail={"licenseId": str(license_id), "validUntil": _iso(end), "graceDays": grace_days,
                         "seats": seats, "systems": systems, "leaseDays": lease_days},
                 ip_address=actor.ip_address)
    issued_by = session.get(StaffUser, actor.user_id)
    return {"license": license_out(row, issued_by.name if issued_by else None, str(license_id)),
            "fileName": file_name(customer.name, end), "token": token}


def list_licenses(session: Session, customer_id: int, params: PageParams) -> tuple[list[dict], int]:
    customer = customers.get_or_404(session, customer_id)
    scope_to_customer(session, customer.id)
    where = License.customer_id == customer.id
    total = session.scalar(select(func.count()).select_from(License).where(where))
    rows = session.execute(select(License, StaffUser.name).outerjoin(StaffUser, StaffUser.id == License.issued_by)
                           .where(where).order_by(License.issued_at.desc(), License.id.desc())
                           .offset(params.offset).limit(params.page_size)).all()
    current_id = (customer.current_license or {}).get("licenseId")
    return [license_out(row, name, current_id) for row, name in rows], total


def license_file(session: Session, actor: CurrentUser, customer_id: int, license_id: uuid.UUID) -> dict:
    customer = customers.get_or_404(session, customer_id)
    scope_to_customer(session, customer.id)
    row = session.scalars(select(License).where(License.customer_id == customer.id,
                                                License.license_id == license_id)).first()
    if row is None:
        raise NotFoundError(Messages.LICENSE_NOT_FOUND)
    audit.record(session, AuditAction.LICENSE_DOWNLOADED, actor.user_id, customer_id=customer.id,
                 detail={"licenseId": str(license_id)}, ip_address=actor.ip_address)
    return {"fileName": file_name(customer.name, row.valid_until), "token": row.token}
