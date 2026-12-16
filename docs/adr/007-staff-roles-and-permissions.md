# ADR-007: Staff roles and permissions

- Status: Proposed
- Date: 16 Dec 2026
- Deciders: Sprint 4 owner
- Related: ADR-003 (staff sign-in), ADR-005 (feeds, `FEEDS:DECRYPT`); MoonDive RBAC standard (roles managed in the
  admin panel); ADPI-be ADR-004 (one permission per route)

## Context

- The MVP CMS had one role, Super Admin, holding every permission, and every new staff account was a Super Admin.
  Anyone added to help with support could issue licenses, manage staff and decrypt customer data.
- A SaaS console needs least privilege: support staff look, license staff issue, auditors read the log, and only a
  few people open customer data or manage access.
- Routes already name exactly one permission each and the token is re-checked against the database on every request,
  so roles can change without touching route logic.

## Options considered

1. **Fixed roles in code.** Simple, but every new kind of job needs a release.
2. **Roles managed in the CMS (chosen).** Super Admins create roles and tick permissions from a catalogue; four system
   roles are seeded. The MoonDive standard for admin panels.
3. **Full access control (per-user grants and denies, scopes).** More than a staff console of a few people needs.

## Decision

- **Catalogue.** One list in `app/core/permissions.py`, keys `MODULE:RESOURCE:ACTION`, viewing split from changing,
  `FEEDS:FEEDS:DECRYPT` on its own. The frontend reads it from `GET /access/catalogue` and keeps no copy of its own
  beyond the key constants.
- **Roles in the database** (`staff_role`): name, description, permission keys, rank (`priority`, lower is more
  senior), `is_system`. Each staff member has exactly one role (`staff_user.role_id`, `RESTRICT` on delete).
- **System roles**, seeded by migration 0005 and kept in step at start-up: Super Admin (`*`, rank 0, locked), License
  Manager (10), Support (20), Auditor (30). Roles Super Admins add rank 100.
- **Enforcement.** The access token carries only `sub`, `sid` and `ver`; the role and its permissions are read from
  the database on every request. `require_permission` stays the only check on routes.
- **Rules**, in `app/modules/roles/service.py` and tested in `tests/test_roles.py`:
  1. No escalation: a role may only hold permissions its editor holds; nobody grants `*`.
  2. No self-change: nobody changes their own role or edits the role they hold.
  3. Seniority: a staff member manages only roles and people ranked below their own role (Super Admin: everyone but
     themselves).
  4. The last active Super Admin keeps the role and stays active.
  5. System roles keep their name and cannot be deleted; Super Admin never changes.
  6. A role still held cannot be deleted.
  7. A role change, or a change to a role's permissions, raises the holders' token version and ends their sessions.
  8. Every access change asks for the actor's current password again (re-authentication) and is audited with before
     and after.
- **Existing data.** Migration 0005 gives every existing staff member the Super Admin role, so nobody loses access.

## Consequences

- Creating staff now needs a role and the creator's password; the frontend's Add staff form and a Change role action
  follow. `/staff` and `/access/*` changes are limited to 10 a minute per IP.
- Permission keys changed (`customers:manage` became `CUSTOMERS:CUSTOMERS:VIEW` and `...:MANAGE`, and so on). CMS-fe
  moved with it in the same change; nothing else calls these routes.
- One more query per request (the role, joined with the user). Acceptable at console scale; cache it if that changes.
- Keep at least two Super Admins (ADR-003 already asks for this for lost phones).
