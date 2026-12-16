#!/bin/sh
# Runs once, when the database volume is first created (docker-entrypoint-initdb.d).
# - cms_app: the role the API connects as. Not the owner, not a superuser, no BYPASSRLS: row-level security applies
#   to it (ADR-001). It gets read and write on tables, never DDL.
# - cms_test: a second database for the test suite (tests refuse a database whose name does not end in _test).
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v app_password="$CMS_APP_PASSWORD" <<'SQL'
CREATE ROLE cms_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'app_password';
CREATE DATABASE cms_test;
SQL

for db in "$POSTGRES_DB" cms_test; do
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$db" -v owner="$POSTGRES_USER" <<'SQL'
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO cms_app;
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner" IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO cms_app;
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner" IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO cms_app;
SQL
done
