"""Alembic environment (ADR-002). Migrations run as the schema owner from MIGRATION_DATABASE_URL, never as the
app's role, so the API never holds the right to change the schema or lift row-level security."""
import os

from alembic import context
from sqlalchemy import create_engine, pool

import app.database.models  # noqa: F401  (registers every module's tables on Base.metadata)
from app.database.base import Base

config = context.config
target_metadata = Base.metadata


def _url() -> str:
    url = os.environ.get("MIGRATION_DATABASE_URL")
    if not url:
        raise RuntimeError("MIGRATION_DATABASE_URL is not set (the schema owner's connection).")
    return url


def _configure(connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)


def run_migrations_offline() -> None:
    context.configure(url=_url(), target_metadata=target_metadata, literal_binds=True, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connection = config.attributes.get("connection")
    if connection is not None:                    # tests pass their own connection
        _configure(connection)
        with context.begin_transaction():
            context.run_migrations()
        return
    engine = create_engine(_url(), poolclass=pool.NullPool)
    with engine.connect() as connection:
        _configure(connection)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
