"""Tenant isolation (ADR-001): PostgreSQL row-level security, tried as the app's own role (cms_app)."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import DBAPIError

from app.database.base import Base
from app.database.tenant import NOT_TENANT_TABLES, TENANT_TABLES, scope_to_customer
from tests.conftest import APP_URL


@pytest.fixture
def app_engine():
    engine = create_engine(APP_URL)
    yield engine
    engine.dispose()


def _customer(connection, name: str) -> int:
    return connection.execute(text(
        "INSERT INTO customer (public_id, name, name_key, status, sync_interval_days, created_at, updated_at) "
        "VALUES (:pid, :name, :key, 'active', 30, now(), now()) RETURNING id"),
        {"pid": uuid.uuid4(), "name": name, "key": name.lower()}).scalar_one()


def _license(connection, customer_id: int) -> None:
    now = datetime.now(timezone.utc)
    connection.execute(text(
        "INSERT INTO license (customer_id, license_id, issued_at, valid_until, grace_days, seats, systems, token, "
        "requires_check_in, created_at, updated_at) VALUES (:c, :lid, :now, :end, 14, 5, '[\"plm\"]', 'token', true, "
        "now(), now())"),
        {"c": customer_id, "lid": uuid.uuid4(), "now": now, "end": now + timedelta(days=30)})


@pytest.fixture
def two_tenants(owner_engine):
    """Acme with two licenses, Beta with one, written as the owner inside each tenant's scope."""
    with owner_engine.begin() as connection:
        acme, beta = _customer(connection, "Acme"), _customer(connection, "Beta")
    for customer_id, count in ((acme, 2), (beta, 1)):
        with owner_engine.begin() as connection:
            connection.execute(text("SELECT set_config('app.customer_id', :v, true)"), {"v": str(customer_id)})
            for _ in range(count):
                _license(connection, customer_id)
    return acme, beta


def _count(connection) -> int:
    return connection.execute(text("SELECT count(*) FROM license")).scalar_one()


def test_the_app_role_cannot_bypass_row_level_security(app_engine):
    with app_engine.connect() as connection:
        row = connection.execute(text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user"))
        assert tuple(row.one()) == (False, False)


def test_every_tenant_table_has_a_forced_policy(owner_engine):
    with owner_engine.connect() as connection:
        for table in TENANT_TABLES:
            flags = connection.execute(text("SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                                            "WHERE relname = :t"), {"t": table}).one()
            assert tuple(flags) == (True, True), table
            assert connection.execute(text("SELECT count(*) FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid "
                                           "WHERE c.relname = :t"), {"t": table}).scalar_one() >= 1


def test_every_table_with_a_customer_id_is_classified(owner_engine):
    """A new table holding customer rows must be put under the policy, or listed with a reason why not."""
    with owner_engine.connect() as connection:
        tables = {name for name in Base.metadata.tables
                  if "customer_id" in {c["name"] for c in inspect(connection).get_columns(name)}}
    assert tables == set(TENANT_TABLES) | set(NOT_TENANT_TABLES)


def test_without_a_scope_the_app_sees_no_tenant_rows(app_engine, two_tenants):
    with app_engine.connect() as connection:
        assert _count(connection) == 0


def test_a_scope_shows_only_that_customers_rows(app_engine, two_tenants):
    acme, beta = two_tenants
    with app_engine.connect() as connection:
        connection.execute(text("SELECT set_config('app.customer_id', :v, true)"), {"v": str(acme)})
        assert _count(connection) == 2
        # Even asking for the other customer by id gives nothing.
        assert connection.execute(text("SELECT count(*) FROM license WHERE customer_id = :b"),
                                  {"b": beta}).scalar_one() == 0


def test_the_scope_ends_with_the_transaction(app_engine, two_tenants):
    acme, _ = two_tenants
    with app_engine.connect() as connection:
        with connection.begin():
            connection.execute(text("SELECT set_config('app.customer_id', :v, true)"), {"v": str(acme)})
            assert _count(connection) == 2
        assert _count(connection) == 0


def test_a_row_for_another_customer_cannot_be_written(app_engine, two_tenants):
    acme, beta = two_tenants
    with app_engine.connect() as connection:
        connection.execute(text("SELECT set_config('app.customer_id', :v, true)"), {"v": str(acme)})
        with pytest.raises(DBAPIError, match="row-level security"):
            _license(connection, beta)


def test_rows_cannot_be_moved_to_another_customer(app_engine, two_tenants):
    acme, beta = two_tenants
    with app_engine.connect() as connection:
        connection.execute(text("SELECT set_config('app.customer_id', :v, true)"), {"v": str(acme)})
        with pytest.raises(DBAPIError, match="row-level security"):
            connection.execute(text("UPDATE license SET customer_id = :b"), {"b": beta})


def test_scope_to_customer_refuses_a_bad_id(app_engine):
    from sqlalchemy.orm import Session
    with Session(app_engine) as session:
        for bad in (0, -1, "1", True):
            with pytest.raises(ValueError):
                scope_to_customer(session, bad)


def test_the_audit_trail_is_append_only_for_the_app(app_engine, owner_engine):
    with owner_engine.begin() as connection:
        connection.execute(text("INSERT INTO audit_event (action, detail, created_at, updated_at) "
                                "VALUES ('customer_created', '{}', now(), now())"))
    for statement in ("UPDATE audit_event SET action = 'x'", "DELETE FROM audit_event"):
        with app_engine.connect() as connection, pytest.raises(DBAPIError, match="permission denied"):
            connection.execute(text(statement))
