"""Imports every module's models, so Base.metadata knows every table (Alembic, tests)."""
from app.modules.audit.models import AuditEvent
from app.modules.auth.models import AuthSession, SignInChallenge, StaffUser
from app.modules.customers.models import Customer
from app.modules.feeds.models import CustomerKey, EnrollmentCode, Feed, Install
from app.modules.licenses.models import License
from app.modules.roles.models import StaffRole

__all__ = ["AuditEvent", "AuthSession", "Customer", "CustomerKey", "EnrollmentCode", "Feed", "Install", "License",
           "SignInChallenge", "StaffRole", "StaffUser"]
