# ADR-001: Multi-tenancy with PostgreSQL row-level security

- Status: Proposed
- Date: 10 Dec 2026
- Deciders: Sprint 4 owner, following the ADPI MVP plan (Part 5.2) and ADPI ADR-001
- Related: ADR-002, ADR-004

## Context

- The CMS is one multi-tenant service for every VividNexus customer. From Part 7 it holds each customer's encrypted
  feeds; today it holds their licenses. One customer's rows must never reach another's screen or feed, even
  when a query is wrong.
- A `WHERE customer_id = ...` in every query is one guard; a forgotten one leaks. The plan asks for a second guard
  in the database.

## Options

1. Application filters only. Simple, but one missed filter leaks.
2. A schema or database per customer. Strong, but every migration runs N times and cross-customer staff views
   need N connections.
3. One schema, `customer_id` on every tenant row, plus PostgreSQL row-level security (RLS). Chosen.

## Decision

- Every tenant table has `customer_id` and the policy `tenant_isolation`: a row is visible and writable only while
  the transaction's `app.customer_id` setting equals its `customer_id` (`USING` and `WITH CHECK`). The policy is
  `FORCE`d, so the table owner is bound too.
- The API connects as `cms_app`: not the owner, not a superuser, no `BYPASSRLS` (ADR-002). Without a scope it sees
  no tenant rows at all.
- Code sets the scope with `scope_to_customer(session, id)` (`app/database/tenant.py`), transaction-local, so it ends
  with the request's transaction and never leaks through the connection pool. Queries still name the customer
  explicitly; RLS is the second guard.
- The customer registry (`customer`) is not a tenant table: staff list across it. The license in force is copied
  onto the customer row (`current_license`) so the list needs no cross-tenant read of licenses.
- `audit_event` has a `customer_id` but is not under the policy: the staff trail spans customers, is read only with
  `audit:read`, and is append-only for `cms_app`. Listed with that reason in `NOT_TENANT_TABLES`.

## Consequences

- Tenant tables today: `license`. Part 7 adds the feed tables; each must be added to `TENANT_TABLES` and get the
  policy in its migration. `tests/test_tenancy.py` fails when a table with `customer_id` is neither.
- Tests run on PostgreSQL only (SQLite has no RLS). CI starts a PostgreSQL service.
- A future cross-customer report must be an explicit, audited path (for example a separate reporting role), never
  a lifted policy.
