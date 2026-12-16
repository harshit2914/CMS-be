"""Machine routes for ADPI installs (ADR-005). No staff sign-in: enrollment proves itself with a one-time code, and
every feed with the install's signature. Only the customer side calls; the CMS never connects to an install."""
import json
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.orm import Session

from app.core.deps import get_session
from app.core.errors import PayloadTooLargeError, UnprocessableError
from app.core.messages import Messages
from app.core.rate_limit import limiter
from app.core.responses import ok
from app.modules.feeds import check_in, service

router = APIRouter(prefix="/agent", tags=["agent"])

ENROLL_LIMIT = "10/minute"
FEED_LIMIT = "60/minute"
CHECK_IN_LIMIT = "30/minute"
_B64 = r"^[A-Za-z0-9+/]+={0,2}$"
_UUID = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"     # lowercase canonical, as signed


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _StrictTypes(BaseModel):
    """Envelope parts: no unknown keys and no type coercion ("3" is not 3), because the service uses the raw JSON
    that the signature covers. Validated from JSON text, so UUIDs still arrive as strings."""
    model_config = ConfigDict(extra="forbid", strict=True)


class EnrollBody(_Strict):
    customerId: UUID
    code: str = Field(min_length=12, max_length=20)
    installPublicKey: str = Field(min_length=40, max_length=64, pattern=_B64)
    proof: str = Field(min_length=80, max_length=100, pattern=_B64)
    adpiVersion: str | None = Field(default=None, max_length=40)


class Usage(_StrictTypes):
    connectedSystems: int = Field(ge=0, le=10_000)
    insightsGenerated: int = Field(ge=0, le=10_000_000)
    insightsAdopted: int = Field(ge=0, le=10_000_000)


class Encryption(_StrictTypes):
    alg: str = Field(max_length=60)
    keyId: str = Field(min_length=16, max_length=16)
    ephemeralPublicKey: str = Field(max_length=64, pattern=_B64)
    wrapNonce: str = Field(max_length=24, pattern=_B64)
    wrappedKey: str = Field(max_length=100, pattern=_B64)
    dataNonce: str = Field(max_length=24, pattern=_B64)
    compression: Literal["gzip"]


class Header(_StrictTypes):
    v: Literal[1]
    feedId: UUID
    customerId: UUID
    installId: UUID
    kind: str = Field(max_length=30)
    schemaVersion: int = Field(ge=1, le=1000)
    createdAt: str = Field(max_length=40)
    usage: Usage
    encryption: Encryption
    ciphertextSha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    ciphertextBytes: int = Field(ge=1)


class EnvelopeBody(_StrictTypes):
    header: Header
    ciphertext: str
    signature: str = Field(min_length=80, max_length=100, pattern=_B64)


class CheckInBody(_StrictTypes):
    """ADR-006. Plain strings, checked by shape only: the signature covers them exactly as sent."""
    v: int = Field(ge=1, le=1)          # not Literal[1], which lets `true` through as 1
    customerId: str = Field(pattern=_UUID)
    installId: str = Field(pattern=_UUID)
    licenseId: str = Field(min_length=1, max_length=80, pattern=r"^[^|]+$")    # "|" separates the signed fields
    sentAt: str = Field(min_length=1, max_length=40)
    nonce: str = Field(pattern=r"^[A-Za-z0-9+/]{22}==$")                       # 16 bytes
    signature: str = Field(pattern=r"^[A-Za-z0-9+/]{86}==$")                   # 64 bytes, Ed25519


@router.post("/enroll", summary="Link an ADPI install with a one-time code")
@limiter.limit(ENROLL_LIMIT)
def enroll(body: EnrollBody, request: Request, session: Session = Depends(get_session)):
    return ok(Messages.ENROLLED, service.enroll(
        session, customer_id=str(body.customerId), code=body.code, install_public_key=body.installPublicKey,
        proof=body.proof, adpi_version=body.adpiVersion, ip=request.client.host if request.client else None))


@router.post("/feeds", summary="Receive one signed, encrypted feed")
@limiter.limit(FEED_LIMIT)
async def receive_feed(request: Request, session: Session = Depends(get_session)):
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > service.MAX_FEED_BYTES:
        raise PayloadTooLargeError(Messages.FEED_TOO_LARGE.format(mb=service.MAX_FEED_BYTES // (1024 * 1024)))
    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw) > service.MAX_FEED_BYTES:
            raise PayloadTooLargeError(Messages.FEED_TOO_LARGE.format(mb=service.MAX_FEED_BYTES // (1024 * 1024)))
    ip = request.client.host if request.client else None
    # Parsing up to 8 MiB is CPU work: keep it off the event loop, with the checks and the store.
    result = await run_in_threadpool(_check_and_receive, session, bytes(raw), ip)
    return ok(Messages.FEED_RECEIVED, result)


@router.post("/check-in", summary="Check in and get a signed lease")
@limiter.limit(CHECK_IN_LIMIT)
def check_in_route(body: CheckInBody, request: Request, session: Session = Depends(get_session)):
    settings = request.app.state.settings
    return ok(Messages.CHECKED_IN, check_in.check_in(
        session, request.app.state.license_signer,
        check_in.CheckIn(customer_id=body.customerId, install_id=body.installId, license_id=body.licenseId,
                         sent_at=body.sentAt, nonce=body.nonce, signature=body.signature),
        lease_days=settings.lease_days, check_in_minutes=settings.check_in_minutes,
        ip=request.client.host if request.client else None))


def _check_and_receive(session: Session, raw: bytes, ip: str | None) -> dict:
    try:
        parsed = EnvelopeBody.model_validate_json(raw)
    except ValidationError as exc:
        raise UnprocessableError(Messages.INVALID_REQUEST) from exc
    # The signature covers the header exactly as sent, so the service works on the raw JSON, not the parsed model.
    envelope = json.loads(raw)
    return service.receive(session, envelope, parsed.header.ciphertextBytes, ip)
