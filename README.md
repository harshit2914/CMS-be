# VividNexus Cloud CMS API (CMS-be)

The multi-tenant cloud CMS of the ADPI MVP (Sprint 4, Part 5): VividNexus staff sign in with a password and an
authenticator code, manage customers, and issue the signed licenses that each customer's on-prem ADPI verifies
offline. Part 7 adds the encrypted feeds from ADPI. Staff hold one role each (Super Admin, License Manager, Support,
Auditor, or one a Super Admin adds), and each role holds a set of permissions (ADR-007).

- API contract (for CMS-fe): [docs/API_CONTRACT.md](docs/API_CONTRACT.md)
- Decisions: [docs/adr/](docs/adr/README.md); threat model: [docs/security/THREAT_MODEL.md](docs/security/THREAT_MODEL.md)

Stack: Python 3.14, FastAPI, SQLAlchemy 2, Alembic, PostgreSQL 17 (row-level security), PyJWT (EdDSA), argon2,
pyotp. Same conventions as ADPI-be: `{ success, message, data }` answers, messages in `app/core/messages.py`, typed
errors, one permission per route.

## Run with Docker

```bash
cp .env.example .env              # fill every secret (generator commands are in the file)
python scripts/dev_keys.py        # dev license signing key and feed root key in .keys-dev/ (git-ignored)
docker compose up -d --build      # db, then migrate (one-off), then api
```

- API: http://127.0.0.1:8100 (Swagger at `/docs` in compose). Health: `GET /health`.
- Sign in as `ADMIN_EMAIL` / `ADMIN_PASSWORD`: the first sign-in sets up the authenticator app (scan the QR in the
  web app, or add the `secret` by hand), then asks for a new password.
- Containers are named `vnx-cms-*` and the database listens on `127.0.0.1:5442`, so they never clash with ADPI's.
- Use `127.0.0.1` in database URLs on Windows: `localhost` can stall on IPv6.

## Run without Docker (API only)

```bash
python -m venv venv && venv/Scripts/pip install -r requirements-dev.txt     # Linux/macOS: venv/bin/
docker compose up -d db
MIGRATION_DATABASE_URL=postgresql+psycopg://cms_owner:...@127.0.0.1:5442/cms alembic upgrade head
DATABASE_URL=postgresql+psycopg://cms_app:...@127.0.0.1:5442/cms LICENSE_SIGNING_KEY_FILE=.keys-dev/license_signing_key.pem \
  uvicorn app.main:create_app --factory --port 8100
```

## Environment variables

| Name | Meaning | Default |
|---|---|---|
| `DATABASE_URL` | PostgreSQL URL of the restricted app role `cms_app` (required) | none |
| `MIGRATION_DATABASE_URL` | URL of the schema owner, for `alembic` only | none |
| `CMS_OWNER_PASSWORD` / `CMS_APP_PASSWORD` | Passwords of the two roles in the Docker database | none |
| `CMS_DB_HOST_PORT` | Host port of the Docker database | `5442` |
| `JWT_SECRET` | Access token secret, at least 32 bytes (required) | none |
| `TOTP_ENCRYPTION_KEY` | Fernet key encrypting authenticator secrets (required) | none |
| `LICENSE_SIGNING_KEY_FILE` | Ed25519 private key that signs licenses; unset: issuing answers 503 | none |
| `FEED_ROOT_KEY_FILE` | 32-byte root key (base64) that wraps every customer's feed key; unset: licenses, codes and opening feeds answer 503 | none |
| `KEY_BACKEND` | Where those two keys live: `file` (the two files above) or `openbao` (OpenBao Transit, [ADR-008](docs/adr/008-keys-in-openbao.md), [setup](docs/OPENBAO.md)) | `file` |
| `OPENBAO_ADDR` / `OPENBAO_ROLE_ID` / `OPENBAO_SECRET_ID_FILE` | OpenBao address and the API's AppRole; required with `KEY_BACKEND=openbao` (compose sets the address and file) | none |
| `CORS_ORIGINS` | Web app origins (CORS and CSRF check), comma separated | `http://localhost:3100,http://127.0.0.1:3100` |
| `ACCESS_TOKEN_MINUTES` / `AUTH_SESSION_DAYS` | Access token life / sign-in life | `15` / `1` |
| `AUTH_COOKIE_SECURE` | Refresh cookie over HTTPS only; `false` only for local http | `true` |
| `API_DOCS_ENABLED` | Serve `/docs` and `/openapi.json` | `false` |
| `LEASE_DAYS` | Days a check-in lease lets ADPI run without a fresh one; written into licenses as `leaseDays` (1 to 30) | `7` |
| `CHECK_IN_MINUTES` | Minutes until ADPI's next check-in, sent with each lease (5 to 1440) | `60` |
| `RATE_LIMIT_ENABLED` | Per-IP limits on sign-in, codes, password change, license issue | `true` |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` / `ADMIN_NAME` | First Super Admin, created when missing (temporary password) | none |
| `TEST_DATABASE_URL` / `TEST_MIGRATION_DATABASE_URL` | Test suite database (name must end in `_test`) | none |

## Licenses and ADPI

1. `python scripts/dev_keys.py` makes the signing key; the License page (or `GET /api/v1/licenses/signing-key`)
   shows its public half and fingerprint.
2. Give ADPI that public key: `python scripts/dev_keys.py --public > ../ADPI-be/app/modules/license/dev_public_key.pem`
   (production: `vividnexus_public_key.pem` in the ADPI image).
3. Create a customer, issue a license, download the `.lic` file; the customer's ADPI Admin installs it on ADPI's
   License page. ADPI pins the customer at the first install and refuses a license that ends sooner (ADPI ADR-006).

## Feeds from ADPI ([ADR-005](docs/adr/005-feeds-envelope.md))

Each ADPI sends four sealed feeds every 30 days: customer profile, silo metadata, insights and actions, and a 1%
Product Memory sample. The CMS never connects to ADPI.

1. Issuing a license makes the customer's feed key (X25519) once; its private half is stored wrapped by the root key,
   its public half goes into the license as `feedKey`.
2. On the customer's page, make an enrollment code (`POST /customers/{id}/enrollment-code`, 24 hours, one use, a new
   one cancels the old) and give it to the customer's ADPI Admin, who pastes it into ADPI.
3. ADPI sends feeds to `POST /api/v1/agent/feeds`. The CMS checks the install's signature, that the install is not
   revoked, the key id, age and size (8 MiB), then stores the feed encrypted and append-only. A repeat answers 409.
4. Usage counts (plain, signed) show on the customer. Opening a feed needs `feeds:decrypt` and a written reason, and is
   audited. Revoking an install refuses its feeds from then on.

## License check-in and lease ([ADR-006](docs/adr/006-license-check-in-and-lease.md))

ADPI checks in every hour at `POST /api/v1/agent/check-in`, signed with its install key. The CMS answers with a
lease: a short JWT signed with the license key (audience `adpi-lease`) saying `active` or `suspended`. A suspended
customer gets a signed `suspended` lease, and ADPI turns read-only (data kept); reactivating brings an `active` lease
at the next check-in. Without a fresh lease for `LEASE_DAYS` days ADPI also turns read-only. Licenses issued with
`requiresCheckIn: false` (air-gapped customers) carry no `leaseDays` and need no check-in. The install list shows
the last check-in, lease status and lease end; status changes are audited.

## Tenancy

Tenant rows (`license`, `customer_key`, `install`, `enrollment_code`, `feed`) are under PostgreSQL row-level security: the API sees one customer's rows only after
`scope_to_customer(session, id)` and none without it (ADR-001). A new table with `customer_id` must get the policy
in its migration and be listed in `app/database/tenant.py`; `tests/test_tenancy.py` fails otherwise.

## Project structure

```
app/
  main.py                create_app: routers (default deny), security headers, CORS
  config.py              settings from the environment
  core/                  errors, messages, enums, permissions, security (tokens, require_permission), pagination
  database/              engine, tenant scope (RLS), migrations (Alembic, run as the owner)
  modules/
    auth/                staff accounts, two-step sign-in, sessions, TOTP
    customers/           tenants
    licenses/            signing and issuing
    staff/               staff management
    roles/               roles, the permission catalogue and the access rules (ADR-007)
    audit/               append-only trail
  tools/                 one-off operator tools (move_keys_to_openbao: ADR-008)
docker/postgres/init/    creates the cms_app role and the cms_test database
docker/openbao/          OpenBao server config and the API's policy (ADR-008, docs/OPENBAO.md)
scripts/dev_keys.py      development signing key
tests/                   PostgreSQL-backed tests (auth, tenancy, licenses, customers, staff, roles, permissions, audit)
```

## Tests and CI

```bash
docker compose up -d db
venv/Scripts/python -m pytest -q          # reads TEST_* from .env
```

The suite migrates `cms_test` down and up, empties tables between tests, and checks among others: RLS as the app
role, license tokens against ADPI's verification rules, two-step sign-in, one permission per route, 401 on every
route without a token, models equal to migrations. CI (`.github/workflows/ci.yml`): ruff, pip-audit, the tests on
a PostgreSQL service, and the Docker build.

## API

See [docs/API_CONTRACT.md](docs/API_CONTRACT.md) for every route with examples. Summary:

| Area | Routes | Permission |
|---|---|---|
| Sign-in | `POST /auth/login`, `/auth/totp`, `/auth/refresh`, `/auth/logout`; `GET /auth/me`; `POST /auth/change-password` | none (own account) |
| Customers | `GET/POST /customers`, `GET/PATCH /customers/{id}` | `customers:manage` |
| Licenses | `GET /licenses/options`, `/licenses/signing-key`; `GET/POST /customers/{id}/licenses`; `GET .../{licenseId}/file` | `licenses:issue` |
| Staff | `GET/POST /staff`, `PATCH /staff/{id}`, `POST /staff/{id}/reset-password`, `/reset-2fa` | `staff:manage` |
| Audit | `GET /audit` | `audit:read` |
