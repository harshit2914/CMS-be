# ADR-002: Database roles and migrations

- Status: Proposed
- Date: 10 Dec 2026
- Deciders: Sprint 4 owner
- Related: ADR-001; ADPI ADR-003 (Alembic)

## Context

RLS only protects against the role that cannot bypass it. If the API connected as the schema owner or a superuser,
one SQL injection or bug could disable policies or read everything.

## Decision

- Two roles. `cms_owner` owns the schema and runs migrations (`MIGRATION_DATABASE_URL`), never the API.
  `cms_app` (`DATABASE_URL`) gets `SELECT, INSERT, UPDATE, DELETE` on tables and nothing else: no DDL, no
  `BYPASSRLS`, and on `audit_event` only `SELECT, INSERT`.
- Locally `docker/postgres/init/01-roles.sh` creates `cms_app`, the `cms_test` database and default privileges; CI
  runs the same script. Migration 0001 grants explicitly too, when the role exists.
- Alembic as in ADPI, but migrations run as a separate step (`migrate` service in compose, a deploy job later), not
  at API start: the API never holds owner credentials.
- Row-level security is written by hand in migrations (autogenerate does not see policies).

## Consequences

- Production needs the same two roles with separate secrets (Part 6, OpenBao).
- `tests/test_migrations.py` checks one head and models equal to the migrated schema; the test setup downgrades to
  base and upgrades on every run.
