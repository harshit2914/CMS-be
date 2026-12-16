"""Installs, enrollment codes and feeds (ADR-005). Every tenant read or write runs inside the customer's scope."""
import base64
import hashlib
import logging
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import NoReturn

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.enums import AuditAction, CustomerStatus, FeedKind
from app.core.errors import (
    BadRequestError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ServiceUnavailableError,
    UnauthorizedError,
    UnprocessableError,
)
from app.core.messages import Messages
from app.core.pagination import PageParams
from app.core.security import CurrentUser
from app.database.base import utcnow
from app.database.tenant import scope_to_customer
from app.modules.audit import service as audit
from app.modules.customers import service as customers
from app.modules.customers.models import Customer
from app.modules.feeds import envelope as env
from app.modules.feeds.models import CustomerKey, EnrollmentCode, Feed, Install
from app.modules.feeds.vault import RootKey, RootKeyError, new_customer_key, private_raw, wrap_context

log = logging.getLogger("cms")

CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"     # 32 symbols, no 0/O or 1/I: 5 bits each, 60 bits a code
CODE_HOURS = 24
MAX_FEED_BYTES = 8 * 1024 * 1024
MAX_FEED_AGE = timedelta(days=35)
MAX_CLOCK_AHEAD = timedelta(minutes=10)


def iso(moment: datetime | None) -> str | None:
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if moment else None


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def normalize_code(code: str) -> str:
    return code.strip().upper().replace(" ", "")


# ---------- customer feed key ----------

def ensure_customer_key(session: Session, root: RootKey | None, customer: Customer) -> CustomerKey:
    """The customer's feed key, made on first need. Call inside the customer's scope."""
    scope_to_customer(session, customer.id)
    existing = session.scalars(select(CustomerKey).where(CustomerKey.customer_id == customer.id)).first()
    if existing is not None:
        return existing
    if root is None:
        raise ServiceUnavailableError(Messages.ROOT_KEY_MISSING)
    private, public_raw = new_customer_key()
    row = CustomerKey(customer_id=customer.id, public_key=env.b64e(public_raw), key_id=env.key_id(public_raw),
                      wrapped_private_key=root.wrap(private_raw(private), wrap_context(str(customer.public_id))),
                      root_key_id=root.key_id)
    session.add(row)
    session.flush()
    return row


def feed_key_claim(key: CustomerKey) -> str:
    """The `feedKey` license claim: the public key, base64url without padding (JWT style)."""
    return base64.urlsafe_b64encode(base64.b64decode(key.public_key)).decode().rstrip("=")


# ---------- enrollment ----------

def create_enrollment_code(session: Session, actor: CurrentUser, customer_id: int) -> dict:
    customer = customers.get_or_404(session, customer_id, for_update=True)
    if customer.status != CustomerStatus.ACTIVE:
        raise ConflictError(Messages.ENROLLMENT_CUSTOMER_SUSPENDED)
    scope_to_customer(session, customer.id)
    now = utcnow()
    session.execute(update(EnrollmentCode).where(EnrollmentCode.customer_id == customer.id,
                                                 EnrollmentCode.used_at.is_(None)).values(used_at=now, updated_at=now))
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(12))
    code = f"{raw[:4]}-{raw[4:8]}-{raw[8:]}"
    expires_at = now + timedelta(hours=CODE_HOURS)
    session.add(EnrollmentCode(customer_id=customer.id, code_hash=_hash(normalize_code(code)), expires_at=expires_at,
                               created_by=actor.user_id))
    session.flush()
    audit.record(session, AuditAction.ENROLLMENT_CODE_CREATED, actor.user_id, customer_id=customer.id,
                 detail={"expiresAt": iso(expires_at)}, ip_address=actor.ip_address)
    return {"code": code, "expiresAt": expires_at}


def customer_by_public_id(session: Session, public_id: str) -> Customer | None:
    try:
        parsed = uuid.UUID(public_id)
    except ValueError:
        return None
    return session.scalars(select(Customer).where(Customer.public_id == parsed)).first()


def refuse(session: Session, action: AuditAction, customer: Customer | None, reason: str, ip: str | None,
            error: Exception) -> NoReturn:
    """Audit a refused machine call, commit that, then raise: the request fails, the trail stays."""
    session.rollback()
    audit.record(session, action, None, customer_id=customer.id if customer else None, detail={"reason": reason},
                 ip_address=ip)
    session.commit()
    raise error


def enroll(session: Session, *, customer_id: str, code: str, install_public_key: str, proof: str,
           adpi_version: str | None, ip: str | None) -> dict:
    customer = customer_by_public_id(session, customer_id)
    refused = BadRequestError(Messages.ENROLLMENT_REFUSED)
    if customer is None:
        refuse(session, AuditAction.ENROLLMENT_REFUSED, None, "unknown customer", ip, refused)
    if customer.status != CustomerStatus.ACTIVE:      # same answer as a wrong code: says nothing about the account
        refuse(session, AuditAction.ENROLLMENT_REFUSED, customer, "customer suspended", ip, refused)
    scope_to_customer(session, customer.id)
    now = utcnow()
    row = session.scalars(select(EnrollmentCode).where(EnrollmentCode.customer_id == customer.id,
                                                       EnrollmentCode.code_hash == _hash(normalize_code(code)))
                          .with_for_update()).first()
    if row is None or row.used_at is not None or row.expires_at <= now:
        refuse(session, AuditAction.ENROLLMENT_REFUSED, customer, "wrong, used or expired code", ip, refused)
    try:
        public_raw = env.b64d(install_public_key, "installPublicKey")
        Ed25519PublicKey.from_public_bytes(public_raw).verify(env.b64d(proof, "proof"),
                                                              env.enroll_message(customer_id, install_public_key))
    except (env.EnvelopeError, InvalidSignature, ValueError):
        refuse(session, AuditAction.ENROLLMENT_REFUSED, customer, "install key proof does not verify", ip,
                BadRequestError(Messages.ENROLLMENT_PROOF_INVALID))
    row.used_at = now
    session.execute(update(Install).where(Install.customer_id == customer.id, Install.revoked_at.is_(None))
                    .values(revoked_at=now, updated_at=now))
    install = Install(customer_id=customer.id, install_id=uuid.uuid4(), public_key=install_public_key,
                      adpi_version=(adpi_version or "")[:40] or None, enrolled_at=now, enrolled_ip=ip)
    session.add(install)
    session.flush()
    customer.install_summary = {"installId": str(install.install_id), "enrolledAt": iso(now),
                                "adpiVersion": install.adpi_version, "lastFeedAt": None, "lastCheckInAt": None,
                                "leaseStatus": None}
    audit.record(session, AuditAction.INSTALL_ENROLLED, None, customer_id=customer.id,
                 detail={"installId": str(install.install_id), "adpiVersion": install.adpi_version}, ip_address=ip)
    key = session.scalars(select(CustomerKey).where(CustomerKey.customer_id == customer.id)).first()
    return {"installId": str(install.install_id), "syncIntervalDays": customer.sync_interval_days,
            "feedKeyId": key.key_id if key else None}


def install_out(row: Install) -> dict:
    return {"installId": str(row.install_id), "enrolledAt": row.enrolled_at, "adpiVersion": row.adpi_version,
            "lastFeedAt": row.last_feed_at, "revokedAt": row.revoked_at, "isActive": row.revoked_at is None,
            "lastCheckInAt": row.last_check_in_at, "leaseStatus": row.lease_status,
            "leaseExpiresAt": row.lease_expires_at}


def list_installs(session: Session, customer_id: int) -> list[dict]:
    customer = customers.get_or_404(session, customer_id)
    scope_to_customer(session, customer.id)
    rows = session.scalars(select(Install).where(Install.customer_id == customer.id)
                           .order_by(Install.enrolled_at.desc(), Install.id.desc())).all()
    return [install_out(row) for row in rows]


def revoke_install(session: Session, actor: CurrentUser, customer_id: int, install_id: uuid.UUID) -> dict:
    customer = customers.get_or_404(session, customer_id, for_update=True)
    scope_to_customer(session, customer.id)
    row = session.scalars(select(Install).where(Install.customer_id == customer.id,
                                                Install.install_id == install_id)).first()
    if row is None:
        raise NotFoundError(Messages.INSTALL_NOT_FOUND)
    if row.revoked_at is None:
        row.revoked_at = utcnow()
        if (customer.install_summary or {}).get("installId") == str(install_id):
            customer.install_summary = None
        audit.record(session, AuditAction.INSTALL_REVOKED, actor.user_id, customer_id=customer.id,
                     detail={"installId": str(install_id)}, ip_address=actor.ip_address)
    session.flush()
    return install_out(row)


# ---------- receiving ----------

def parse_time(value: str) -> datetime:
    moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if moment.tzinfo is None:
        raise ValueError("no time zone")
    return moment


def receive(session: Session, envelope: dict, size_bytes: int, ip: str | None) -> dict:
    """Check and store one envelope without opening it (ADR-005, "What the CMS checks before storing")."""
    header = envelope["header"]
    customer = customer_by_public_id(session, header["customerId"])
    unknown = UnauthorizedError(Messages.FEED_UNKNOWN_INSTALL)
    if customer is None:                # nothing proves who sent it: logged, not audited (no audit flood)
        log.warning("Feed refused from %s: unknown customer", ip)
        raise unknown
    scope_to_customer(session, customer.id)
    install = session.scalars(select(Install).where(Install.customer_id == customer.id,
                                                    Install.install_id == uuid.UUID(header["installId"]),
                                                    Install.revoked_at.is_(None))).first()
    if install is None:
        log.warning("Feed refused from %s for customer %s: unknown or revoked install", ip, customer.id)
        raise unknown
    try:
        checked = env.verify_signature(envelope, env.b64d(install.public_key, "install key"))
    except env.EnvelopeError as exc:
        refuse(session, AuditAction.FEED_REFUSED, customer, str(exc), ip,
                UnauthorizedError(Messages.FEED_REFUSED.format(reason=str(exc))))
    if customer.status != CustomerStatus.ACTIVE:
        # Checked after the signature, so only the real install learns it. No new customer data is taken in while
        # suspended; ADPI treats 403 as final for that feed and sends fresh ones once reactivated (ADR-005).
        refuse(session, AuditAction.FEED_REFUSED, customer, "customer suspended", ip,
                ForbiddenError(Messages.FEED_CUSTOMER_SUSPENDED))
    problem = _header_problem(session, customer, header)
    if problem:
        refuse(session, AuditAction.FEED_REFUSED, customer, problem, ip,
                UnprocessableError(Messages.FEED_REFUSED.format(reason=problem)))
    if session.scalar(select(func.count()).select_from(Feed).where(Feed.feed_id == uuid.UUID(header["feedId"]))):
        raise ConflictError(Messages.FEED_DUPLICATE)
    now = utcnow()
    session.add(Feed(customer_id=customer.id, feed_id=uuid.UUID(header["feedId"]), install_id=install.id,
                     kind=header["kind"], schema_version=header["schemaVersion"],
                     source_created_at=parse_time(header["createdAt"]), received_at=now, size_bytes=size_bytes,
                     usage=header["usage"], header=header, ciphertext=checked.ciphertext,
                     signature=envelope["signature"]))
    install.last_feed_at = now
    next_due = now + timedelta(days=customer.sync_interval_days)
    customer.feed_summary = {"lastFeedAt": iso(now), "nextDueAt": iso(next_due), "usage": header["usage"]}
    if customer.install_summary:
        customer.install_summary = {**customer.install_summary, "lastFeedAt": iso(now)}
    try:
        session.flush()
    except IntegrityError as exc:       # the same feed arrived twice at once: the second is a repeat
        session.rollback()
        raise ConflictError(Messages.FEED_DUPLICATE) from exc
    audit.record(session, AuditAction.FEED_RECEIVED, None, customer_id=customer.id,
                 detail={"feedId": header["feedId"], "kind": header["kind"], "sizeBytes": size_bytes,
                         "usage": header["usage"]}, ip_address=ip)
    return {"feedId": header["feedId"], "receivedAt": now, "nextDueAt": next_due}


def _header_problem(session: Session, customer: Customer, header: dict) -> str | None:
    if header["kind"] not in set(FeedKind):
        return f"unknown kind {header['kind']}"
    key = session.scalars(select(CustomerKey).where(CustomerKey.customer_id == customer.id)).first()
    if key is None or header["encryption"]["keyId"] != key.key_id:
        return "locked with a key that is not this customer's current feed key; install a new license"
    try:
        created = parse_time(header["createdAt"])
    except ValueError:
        return "createdAt is not an ISO time with a zone"
    now = utcnow()
    if created > now + MAX_CLOCK_AHEAD or created < now - MAX_FEED_AGE:
        return "createdAt is too far from now"
    return None


# ---------- reading ----------

def feed_out(row: Feed, install_ids: dict[int, str]) -> dict:
    return {"feedId": str(row.feed_id), "kind": row.kind, "schemaVersion": row.schema_version,
            "createdAt": row.source_created_at, "receivedAt": row.received_at, "sizeBytes": row.size_bytes,
            "installId": install_ids.get(row.install_id), "usage": row.usage}


def list_feeds(session: Session, customer_id: int, params: PageParams, kind: str | None) -> tuple[list[dict], int]:
    customer = customers.get_or_404(session, customer_id)
    scope_to_customer(session, customer.id)
    where = [Feed.customer_id == customer.id] + ([Feed.kind == kind] if kind else [])
    total = session.scalar(select(func.count()).select_from(Feed).where(*where))
    rows = session.scalars(select(Feed).where(*where).order_by(Feed.received_at.desc(), Feed.id.desc())
                           .offset(params.offset).limit(params.page_size)).all()
    installs = {row.id: str(row.install_id) for row in session.scalars(
        select(Install).where(Install.customer_id == customer.id))}
    return [feed_out(row, installs) for row in rows], total


def open_feed(session: Session, root: RootKey | None, actor: CurrentUser, customer_id: int, feed_id: uuid.UUID,
              reason: str) -> dict:
    if root is None:
        raise ServiceUnavailableError(Messages.ROOT_KEY_MISSING)
    customer = customers.get_or_404(session, customer_id)
    scope_to_customer(session, customer.id)
    row = session.scalars(select(Feed).where(Feed.customer_id == customer.id, Feed.feed_id == feed_id)).first()
    if row is None:
        raise NotFoundError(Messages.FEED_NOT_FOUND)
    key = session.scalars(select(CustomerKey).where(CustomerKey.customer_id == customer.id)).first()
    try:
        private = X25519PrivateKey.from_private_bytes(
            root.unwrap(key.wrapped_private_key, wrap_context(str(customer.public_id))))
        payload = env.open_payload(row.header, row.ciphertext, private)
    except RootKeyError as exc:
        log.error("Feed %s: the customer key does not open with the root key in use", feed_id)
        raise ServiceUnavailableError(Messages.ROOT_KEY_MISSING) from exc
    except env.EnvelopeError as exc:
        raise UnprocessableError(Messages.FEED_UNREADABLE.format(reason=str(exc))) from exc
    audit.record(session, AuditAction.FEED_OPENED, actor.user_id, customer_id=customer.id,
                 detail={"feedId": str(feed_id), "kind": row.kind, "reason": reason}, ip_address=actor.ip_address)
    return {"feedId": str(feed_id), "kind": row.kind, "schemaVersion": row.schema_version,
            "createdAt": row.source_created_at, "payload": payload}
