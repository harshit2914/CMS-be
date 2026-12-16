"""Licenses (licenses:issue): options, the public signing key, issue, list, download again."""
import uuid
from datetime import date
from http import HTTPStatus

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.core.deps import get_session
from app.core.errors import ServiceUnavailableError
from app.core.messages import Messages
from app.core.pagination import PageParams, page_out, page_params
from app.core.rate_limit import limiter
from app.core.responses import ok
from app.core.security import CurrentUser, can_issue_licenses, can_view_licenses
from app.modules.licenses import service
from app.modules.licenses.signer import ALGORITHM

router = APIRouter(tags=["licenses"])

ISSUE_LIMIT = "20/minute"


class IssueLicenseBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    validUntil: date
    graceDays: int = Field(default=14, ge=0, le=service.MAX_GRACE_DAYS)
    seats: int = Field(ge=1, le=service.MAX_SEATS)
    systems: list[str] = Field(min_length=1, max_length=20)
    note: str | None = Field(default=None, max_length=500)
    # ADR-006: on by default; off only for offline (air-gapped) customers, who then get no lease and no suspension.
    requiresCheckIn: bool = True


@router.get("/licenses/options", summary="Limits and system types for a new license")
def license_options(_: CurrentUser = Depends(can_issue_licenses)):
    return ok(Messages.LICENSE_OPTIONS, service.options())


@router.get("/licenses/signing-key", summary="The public key ADPI ships with")
def signing_key(request: Request, _: CurrentUser = Depends(can_view_licenses)):
    signer = request.app.state.license_signer
    if signer is None:
        raise ServiceUnavailableError(Messages.SIGNING_KEY_MISSING)
    return ok(Messages.SIGNING_KEY, {"algorithm": ALGORITHM, "publicKeyPem": signer.public_key_pem,
                                     "fingerprint": signer.fingerprint})


@router.get("/customers/{customer_id}/licenses", summary="A customer's licenses, newest first")
def list_licenses(customer_id: int, params: PageParams = Depends(page_params),
                  _: CurrentUser = Depends(can_view_licenses), session: Session = Depends(get_session)):
    items, total = service.list_licenses(session, customer_id, params)
    return ok(Messages.LICENSES, page_out(items, params, total))


@router.post("/customers/{customer_id}/licenses", status_code=HTTPStatus.CREATED, summary="Issue a license")
@limiter.limit(ISSUE_LIMIT)
def issue_license(customer_id: int, body: IssueLicenseBody, request: Request,
                  actor: CurrentUser = Depends(can_issue_licenses), session: Session = Depends(get_session)):
    return ok(Messages.LICENSE_ISSUED, service.issue(
        session, request.app.state.license_signer, request.app.state.feed_root_key, actor, customer_id, valid_until=body.validUntil,
        grace_days=body.graceDays, seats=body.seats, systems=body.systems, note=body.note,
        lease_days=request.app.state.settings.lease_days if body.requiresCheckIn else None))


@router.get("/customers/{customer_id}/licenses/{license_id}/file", summary="Download a license again")
def license_file(customer_id: int, license_id: uuid.UUID, actor: CurrentUser = Depends(can_issue_licenses),
                 session: Session = Depends(get_session)):
    return ok(Messages.LICENSE_FILE, service.license_file(session, actor, customer_id, license_id))
