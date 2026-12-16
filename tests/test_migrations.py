"""Migrations (ADR-002): one head, and the models match the migrated schema."""
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory

from app.database.base import Base
from tests.conftest import _alembic


def test_there_is_one_head(owner_engine):
    with owner_engine.connect() as connection:
        assert len(ScriptDirectory.from_config(_alembic(connection)).get_heads()) == 1


def test_models_match_the_migrated_schema(owner_engine):
    with owner_engine.connect() as connection:
        context = MigrationContext.configure(connection, opts={"compare_type": True})
        assert compare_metadata(context, Base.metadata) == []


def test_check_in_migration_marks_older_licenses_as_offline_and_downgrades_cleanly(owner_engine):
    """0004 (ADR-006): licenses signed before it carry no `leaseDays`, so they must read as not requiring check-in."""
    from sqlalchemy import inspect, text

    from alembic import command
    with owner_engine.connect() as connection:
        config = _alembic(connection)
        command.downgrade(config, "0003")
        try:
            assert "requires_check_in" not in {c["name"] for c in inspect(connection).get_columns("license")}
            assert "lease_status" not in {c["name"] for c in inspect(connection).get_columns("install")}
            customer = connection.execute(text(
                "INSERT INTO customer (public_id, name, name_key, status, sync_interval_days, created_at, updated_at) "
                "VALUES (gen_random_uuid(), 'Old Co', 'old co', 'active', 30, now(), now()) RETURNING id")).scalar_one()
            connection.execute(text("SELECT set_config('app.customer_id', :c, false)"), {"c": str(customer)})
            connection.execute(text(
                "INSERT INTO license (customer_id, license_id, issued_at, valid_until, grace_days, seats, systems, "
                "token, created_at, updated_at) VALUES (:c, gen_random_uuid(), now(), now() + interval '1 day', 14, 5, "
                "'[\"plm\"]', 'old.token.here', now(), now())"), {"c": customer})
        finally:
            command.upgrade(config, "head")
            connection.commit()
        assert connection.execute(text("SELECT requires_check_in FROM license")).scalars().all() == [False]
        connection.execute(text("SELECT set_config('app.customer_id', '', false)"))
        connection.commit()
