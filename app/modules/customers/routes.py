"""Customers (customers:manage)."""
from http import HTTPStatus

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.core.deps import get_session
from app.core.enums import CustomerStatus
from app.core.messages import Messages
from app.core.pagination import PageParams, page_out, page_params
from app.core.responses import ok
from app.core.security import CurrentUser, can_manage_customers, can_view_customers
from app.modules.customers import service

router = APIRouter(prefix="/customers", tags=["customers"])

_NAME = r"^\S(.*\S)?$"          # no leading or trailing spaces


class CreateCustomerBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=120, pattern=_NAME)
    industry: str | None = Field(default=None, max_length=120)
    syncIntervalDays: int = Field(default=30, ge=1, le=365)


class UpdateCustomerBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=2, max_length=120, pattern=_NAME)
    industry: str | None = Field(default=None, max_length=120)
    syncIntervalDays: int | None = Field(default=None, ge=1, le=365)
    status: CustomerStatus | None = None


@router.get("", summary="List customers")
def list_customers(params: PageParams = Depends(page_params), q: str | None = Query(None, max_length=120),
                   status: CustomerStatus | None = None, _: CurrentUser = Depends(can_view_customers),
                   session: Session = Depends(get_session)):
    items, total = service.list_customers(session, params, q.strip() if q else None, status)
    return ok(Messages.CUSTOMERS, page_out(items, params, total))


@router.post("", status_code=HTTPStatus.CREATED, summary="Create a customer")
def create_customer(body: CreateCustomerBody, actor: CurrentUser = Depends(can_manage_customers),
                    session: Session = Depends(get_session)):
    return ok(Messages.CUSTOMER_CREATED,
              service.create(session, actor, body.name, body.industry, body.syncIntervalDays))


@router.get("/{customer_id}", summary="One customer")
def get_customer(customer_id: int, _: CurrentUser = Depends(can_view_customers),
                 session: Session = Depends(get_session)):
    return ok(Messages.CUSTOMER, service.customer_out(service.get_or_404(session, customer_id)))


@router.patch("/{customer_id}", summary="Edit or suspend a customer")
def update_customer(customer_id: int, body: UpdateCustomerBody, actor: CurrentUser = Depends(can_manage_customers),
                    session: Session = Depends(get_session)):
    # `industry: null` clears it; other fields are left alone when absent or null.
    changes = {key: value for key, value in body.model_dump(exclude_unset=True).items()
               if value is not None or key == "industry"}
    return ok(Messages.CUSTOMER_UPDATED, service.update(session, actor, customer_id, changes))
