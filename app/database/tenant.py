"""Tenant scope for row-level security (ADR-001).

Every tenant table (one row belongs to one customer) has a PostgreSQL policy that shows and accepts only rows whose
`customer_id` equals the `app.customer_id` setting of the current transaction. The app connects as a role that
cannot bypass the policy, so a query that forgot its `WHERE customer_id = ...` still sees one customer at most, and
a query run without a scope sees nothing.

Use `scope_to_customer(session, id)` before reading or writing tenant rows. The setting is transaction-local
(`set_config(..., true)`): it ends at commit or rollback, so it never leaks to the next request on a pooled
connection.
"""
from sqlalchemy import text
from sqlalchemy.orm import Session

TENANT_SETTING = "app.customer_id"
# Tables under the tenant policy. tests/test_tenancy.py checks the database has the policy on each and that every
# model with a customer_id column is either listed here or in NOT_TENANT_TABLES.
TENANT_TABLES = ("license", "customer_key", "install", "enrollment_code", "feed")
# Tables with a customer_id that are deliberately not under the policy, and why.
NOT_TENANT_TABLES = {
    "audit_event": "the staff audit trail spans customers; read only with audit:read, append-only",
}


def scope_to_customer(session: Session, customer_id: int) -> None:
    if not isinstance(customer_id, int) or isinstance(customer_id, bool) or customer_id < 1:
        raise ValueError("customer_id must be a positive integer")
    session.execute(text("SELECT set_config(:name, :value, true)"),
                    {"name": TENANT_SETTING, "value": str(customer_id)})


def current_scope(session: Session) -> int | None:
    value = session.scalar(text("SELECT current_setting(:name, true)"), {"name": TENANT_SETTING})
    return int(value) if value else None
