"""License check-in (ADR-006): an install proves itself with its key and gets a short signed lease that says whether
its customer is active or suspended. Only a signed answer can make ADPI read-only, so a suspended customer gets a
200 with a `suspended` lease here, never a 403 (a plain refusal could also come from a fake server)."""
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.enums import AuditAction, CustomerStatus, LeaseStatus
from app.core.errors import ServiceUnavailableError, UnauthorizedError, UnprocessableError
from app.core.messages import Messages
from app.database.base import utcnow
from app.database.tenant import scope_to_customer
from app.modules.audit import service as audit
from app.modules.customers.models import Customer
from app.modules.feeds import envelope as env
from app.modules.feeds.models import Install
from app.modules.feeds.service import MAX_CLOCK_AHEAD, customer_by_public_id, iso, parse_time, refuse
from app.modules.licenses.signer import LEASE_AUDIENCE, LicenseSigner

log = logging.getLogger("cms")

MAX_CLOCK_SKEW = MAX_CLOCK_AHEAD           # sentAt may be this far from the CMS clock, either way


@dataclass(frozen=True)
class CheckIn:
    """The request fields exactly as sent: the signature covers these strings."""
    customer_id: str
    install_id: str
    license_id: str
    sent_at: str
    nonce: str
    signature: str


def check_in(session: Session, signer: LicenseSigner | None, request: CheckIn, *, lease_days: int,
             check_in_minutes: int, ip: str | None) -> dict:
    """Checks in the order of ADR-006, then signs a lease and records the check-in on the install."""
    customer, install = _known_install(session, request, ip)
    _check_signature(session, customer, install, request, ip)
    _check_sent_at(session, customer, request, ip)
    if signer is None:
        raise ServiceUnavailableError(Messages.SIGNING_KEY_MISSING)
    now = utcnow().replace(microsecond=0)
    status = LeaseStatus.ACTIVE if customer.status == CustomerStatus.ACTIVE else LeaseStatus.SUSPENDED
    expires_at = now + timedelta(days=lease_days)
    lease = signer.sign_for(LEASE_AUDIENCE, {
        "sub": str(customer.public_id), "jti": str(uuid.uuid4()), "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()), "installId": str(install.install_id), "licenseId": request.license_id,
        "status": str(status), "nonce": request.nonce})
    _record(session, customer, install, status, now, expires_at, ip)
    return {"lease": lease, "status": str(status), "leaseExpiresAt": iso(expires_at),
            "nextCheckInAt": iso(now + timedelta(minutes=check_in_minutes))}


def _known_install(session: Session, request: CheckIn, ip: str | None) -> tuple[Customer, Install]:
    """Step 1: nothing proves who sent an unknown install's check-in, so it is logged, not audited (no flood)."""
    unknown = UnauthorizedError(Messages.CHECK_IN_UNKNOWN_INSTALL)
    customer = customer_by_public_id(session, request.customer_id)
    if customer is None:
        log.warning("Check-in refused from %s: unknown customer", ip)
        raise unknown
    scope_to_customer(session, customer.id)
    install = session.scalars(select(Install).where(Install.customer_id == customer.id,
                                                    Install.install_id == uuid.UUID(request.install_id),
                                                    Install.revoked_at.is_(None))
                              .with_for_update()).first()     # one check-in per install at a time: one audit per change
    if install is None:
        log.warning("Check-in refused from %s for customer %s: unknown or revoked install", ip, customer.id)
        raise unknown
    return customer, install


def _check_signature(session: Session, customer: Customer, install: Install, request: CheckIn,
                     ip: str | None) -> None:
    message = env.check_in_message(request.customer_id, request.install_id, request.license_id, request.sent_at,
                                   request.nonce)
    try:
        Ed25519PublicKey.from_public_bytes(env.b64d(install.public_key, "install key")).verify(
            env.b64d(request.signature, "signature"), message)
    except (env.EnvelopeError, InvalidSignature, ValueError):
        reason = "the signature does not match the install's key"
        refuse(session, AuditAction.CHECK_IN_REFUSED, customer, reason, ip,
               UnauthorizedError(Messages.CHECK_IN_REFUSED.format(reason=reason)))


def _check_sent_at(session: Session, customer: Customer, request: CheckIn, ip: str | None) -> None:
    """A signed check-in replayed later is refused once its sentAt is old; the nonce echo covers the rest (ADPI
    accepts only the lease for the nonce it just sent)."""
    reason = None
    try:
        sent_at = parse_time(request.sent_at)
    except ValueError:
        reason = "sentAt is not an ISO time with a zone"
    else:
        if abs(utcnow() - sent_at) > MAX_CLOCK_SKEW:
            reason = "sentAt is too far from now"
    if reason:
        refuse(session, AuditAction.CHECK_IN_REFUSED, customer, reason, ip,
               UnprocessableError(Messages.CHECK_IN_REFUSED.format(reason=reason)))


def _record(session: Session, customer: Customer, install: Install, status: LeaseStatus, now: datetime,
            expires_at: datetime, ip: str | None) -> None:
    """Bookkeeping on every accepted check-in; the audit trail only on a change of lease status (first check-in,
    active to suspended, suspended to active), so an hourly check-in does not flood it."""
    previous = install.lease_status
    install.last_check_in_at, install.lease_status, install.lease_expires_at = now, str(status), expires_at
    summary = customer.install_summary or {}
    if summary.get("installId") == str(install.install_id):
        customer.install_summary = {**summary, "lastCheckInAt": iso(now), "leaseStatus": str(status)}
    session.flush()
    if previous != status:
        audit.record(session, AuditAction.LEASE_STATUS_CHANGED, None, customer_id=customer.id,
                     detail={"installId": str(install.install_id), "from": previous, "to": str(status)},
                     ip_address=ip)
