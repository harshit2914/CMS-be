# VividNexus Cloud CMS API contract (v1)

The MVP CMS is a Super Admin view (ADPI MVP plan, Part 5): staff sign in with a password plus an authenticator code,
manage customers, and issue the signed licenses that ADPI on-prem verifies offline (ADPI ADR-006).

- Base URL: `/api/v1`. Local: API on `http://localhost:8100`, web app on `http://localhost:3100`.
- Every answer: `{ "success": boolean, "message": string, "data": ... }`. Errors carry a human `message`; `data` is
  null or details (422 validation errors list).
- Dates are ISO 8601 strings in UTC (`2026-12-10T08:30:00Z`); a date-only field is `YYYY-MM-DD`.
- Lists are paginated: query `page` (from 1), `pageSize` (1 to 100, default 20); answer
  `{ items, page, pageSize, total }`.

## Sessions

- The access token comes in the response body and lives in browser memory only; send `Authorization: Bearer <token>`.
- The refresh token is the `cms_rt` cookie (HttpOnly, SameSite=Strict, path `/api/v1/auth`). `POST /auth/refresh`
  and `POST /auth/logout` need the header `X-Requested-With: vividnexus-cms` and an allowed `Origin` (CSRF guard),
  and the browser call must use `withCredentials: true`.
- A 401 on any other call: try `/auth/refresh` once, then send the user to sign-in.
- While `user.mustChangePassword` is true, every route except `GET /auth/me`, `POST /auth/change-password` and
  `POST /auth/logout` answers 403 with message `Choose a new password before you continue.`

### Sign-in: password, then the authenticator code

1. `POST /auth/login` `{ email, password }` (5 a minute per IP). Wrong email or password, or a locked account, all
   give the same 401. On success (no session yet):
   ```json
   { "step": "totp", "challenge": "<opaque>", "expiresIn": 300, "enrollment": null }
   ```
   First sign-in of an account without 2FA: `step` is `"enroll"` and
   `enrollment: { "secret": "BASE32...", "otpauthUri": "otpauth://totp/VividNexus%20CMS:brion@...?..." }`; show a QR
   code of `otpauthUri` and the secret for manual entry.
2. `POST /auth/totp` `{ challenge, code }` (`code`: 6 digits; 10 a minute per IP). Same call for both steps. A wrong
   code: 401 `That code is not right. Enter the current 6-digit code from your authenticator app.`; an expired or
   used challenge: 401 `Your sign-in took too long. Start again.` (restart at step 1). Five wrong codes lock the
   account like wrong passwords. Success gives the session:
   ```json
   { "accessToken": "...", "expiresIn": 900, "user": { ...User } }
   ```

### Other auth routes

| Method | Path | Body | Answer |
|---|---|---|---|
| GET | `/auth/me` | | `User` |
| POST | `/auth/change-password` | `{ currentPassword, newPassword }` (12 to 128 characters) | session (as above); ends other sessions |
| POST | `/auth/refresh` | (cookie) | session |
| POST | `/auth/logout` | (cookie) | `null` |

`User`:
```json
{ "id": 1, "email": "brion@vividnexus.example", "name": "Brion", "roleId": 1, "role": "super_admin",
  "roleLabel": "Super Admin", "permissions": ["ACCESS:ROLES:MANAGE", "ACCESS:ROLES:VIEW", "..."],
  "mustChangePassword": false, "totpEnabled": true, "lastSignInAt": "2026-12-10T08:30:00Z" }
```

## Permissions

Keys are `MODULE:RESOURCE:ACTION` (ADR-007). `GET /access/catalogue` lists them with labels and groups.

| Permission | Allows |
|---|---|
| `CUSTOMERS:CUSTOMERS:VIEW` | Customers: list and read |
| `CUSTOMERS:CUSTOMERS:MANAGE` | Customers: create, edit, suspend, reactivate |
| `LICENSES:LICENSES:VIEW` | A customer's licenses; the signing public key |
| `LICENSES:LICENSES:ISSUE` | Issue a license, license options, download a license file |
| `INSTALLS:INSTALLS:VIEW` | A customer's ADPI installs |
| `INSTALLS:ENROLLMENT:CREATE` | One-time enrollment code |
| `INSTALLS:INSTALLS:REVOKE` | Revoke an install |
| `FEEDS:FEEDS:VIEW` | Feeds received: list and usage counts, never content |
| `FEEDS:FEEDS:DECRYPT` | Open (decrypt) one feed, with a reason; every open is audited |
| `ACCESS:STAFF:VIEW` | Staff list |
| `ACCESS:STAFF:MANAGE` | Create, rename, deactivate staff; reset password or 2FA |
| `ACCESS:ROLES:VIEW` | Roles and the catalogue |
| `ACCESS:ROLES:MANAGE` | Create, edit, delete roles |
| `ACCESS:USERS:ASSIGN` | Give a staff member a role (also needed to create staff) |
| `AUDIT:LOGS:VIEW` | Audit log |

System roles (seeded, never deleted or renamed):

| Role (`role`) | Rank | Permissions |
|---|---|---|
| Super Admin (`super_admin`) | 0 | `*`, every permission; cannot be edited |
| License Manager (`license_manager`) | 10 | Customers view and manage, Licenses view and issue, Installs (all three), Feeds view |
| Support (`support`) | 20 | Customers, Licenses, Installs and Feeds: view only |
| Auditor (`auditor`) | 30 | Audit log, Customers view |

Roles Super Admins add rank 100 and have `role: null`. Lower rank is more senior. Screens follow `user.permissions`,
never the role name; Super Admin's list holds every key.

## Customers (read `CUSTOMERS:CUSTOMERS:VIEW`, writes `CUSTOMERS:CUSTOMERS:MANAGE`)

| Method | Path | Body / query | Answer |
|---|---|---|---|
| GET | `/customers` | `page`, `pageSize`, `q` (name contains), `status` (`active`, `suspended`) | page of `Customer` |
| POST | `/customers` | `{ name (2-120), industry? (max 120), syncIntervalDays? (1-365, default 30) }` | 201 `Customer`; 409 name taken |
| GET | `/customers/{id}` | | `Customer`; 404 |
| PATCH | `/customers/{id}` | any of `name`, `industry`, `syncIntervalDays`, `status` | `Customer` |

`Customer`:
```json
{ "id": 7, "customerId": "6f1c...-uuid", "name": "Acme Retail", "industry": "Apparel and footwear",
  "status": "active", "syncIntervalDays": 30,
  "currentLicense": { "licenseId": "uuid", "issuedAt": "...", "validUntil": "2027-12-31T23:59:59Z",
                      "graceDays": 14, "seats": 50, "systems": ["plm", "erp"] },
  "install": { "installId": "uuid", "enrolledAt": "...", "adpiVersion": "0.3.0", "lastFeedAt": "...",
               "lastCheckInAt": "...", "leaseStatus": "active" },
  "feeds": { "lastFeedAt": "...", "nextDueAt": "...",
             "usage": { "connectedSystems": 4, "insightsGenerated": 12, "insightsAdopted": 3 } },
  "createdAt": "...", "updatedAt": "..." }
```
`install` is null until an ADPI install enrolls; its `lastCheckInAt` and `leaseStatus` (`active`, `suspended`) are
null until its first check-in (ADR-006); `feeds` is null until the first feed arrives (Part 7).
`customerId` is the id inside every license (`sub`); ADPI pins it at the first install. `currentLicense` is null
before the first license.

## Licenses (read `LICENSES:LICENSES:VIEW`; options, issue and file `LICENSES:LICENSES:ISSUE`)

| Method | Path | Body / query | Answer |
|---|---|---|---|
| GET | `/licenses/options` | | `{ systemTypes: string[], maxGraceDays: 90, maxSeats: 10000, maxYears: 3 }` |
| GET | `/licenses/signing-key` | | `{ algorithm: "EdDSA", publicKeyPem, fingerprint }` (the key ADPI ships with) |
| GET | `/customers/{id}/licenses` | `page`, `pageSize` | page of `License`, newest first |
| POST | `/customers/{id}/licenses` | `{ validUntil: "YYYY-MM-DD", graceDays (0-90, default 14), seats (1-10000), systems: string[] (from `systemTypes`, at least one, no repeats), note? (max 500), requiresCheckIn? (default true) }` | 201 `{ license: License, fileName, token }` |
| GET | `/customers/{id}/licenses/{licenseId}/file` | | `{ fileName, token }` (download again; audited) |

Issue rules (each a 409 or 422 with its message): the customer must be active; `validUntil` must be after today and
at most `maxYears` ahead; it must not be before the current license's end (ADPI refuses such a license). The license
is valid until the end of `validUntil` (23:59:59 UTC). With `requiresCheckIn` (default) the token carries
`leaseDays` (the CMS setting `LEASE_DAYS`, default 7) and ADPI must check in for a lease (ADR-006); turn it off only
for offline (air-gapped) customers, whose license then works as before, with no lease.

Save `token` as the text content of `fileName` (`acme-retail-2027-12-31.lic`); the customer's ADPI Admin pastes or
uploads it on ADPI's License page.

`License`:
```json
{ "licenseId": "uuid", "issuedAt": "...", "validUntil": "...", "graceDays": 14, "seats": 50,
  "systems": ["plm", "erp"], "note": "Annual renewal", "issuedBy": { "id": 1, "name": "Brion" },
  "isCurrent": true, "requiresCheckIn": true }
```

## ADPI installs and feeds (Part 7, ADR-005)

| Method | Path | Body / query | Permission | Answer |
|---|---|---|---|---|
| POST | `/customers/{id}/enrollment-code` | | `INSTALLS:ENROLLMENT:CREATE` | 201 `{ code: "K7P2-9XQM-4HTR", expiresAt }`, shown once; an earlier unused code stops working; 409 while the customer is suspended |
| GET | `/customers/{id}/installs` | | `INSTALLS:INSTALLS:VIEW` | `Install[]`, newest first |
| POST | `/customers/{id}/installs/{installId}/revoke` | | `INSTALLS:INSTALLS:REVOKE` | `Install`; its feeds are refused from then on |
| GET | `/customers/{id}/feeds` | `page`, `pageSize`, `kind?` | `FEEDS:FEEDS:VIEW` | page of `Feed`, newest first |
| POST | `/customers/{id}/feeds/{feedId}/open` | `{ reason }` (10 to 500 characters) | `FEEDS:FEEDS:DECRYPT` | `{ feedId, kind, schemaVersion, createdAt, payload: object }`; audited with the reason |

`Install`: `{ installId, enrolledAt, adpiVersion, lastFeedAt, revokedAt, isActive, lastCheckInAt, leaseStatus,
leaseExpiresAt }`; the last three are null until the first check-in (ADR-006). `leaseStatus` is `active` or
`suspended`.

`Feed`: `{ feedId, kind, schemaVersion, createdAt, receivedAt, sizeBytes, installId,
usage: { connectedSystems, insightsGenerated, insightsAdopted } }`. Kinds and their labels: `customer_profile`
(Customer profile), `silo_metadata` (Silo metadata), `insights_actions` (Insights and actions), `memory_sample`
(Product Memory sample, about 1%). `payload` is any JSON object; show it read-only (a collapsible JSON view is
enough), never cache it, and drop it when the dialog closes.

Machine routes (no staff sign-in; signed by the install, see ADR-005): `POST /agent/enroll`, `POST /agent/feeds`. A suspended
customer cannot enroll (400) and its feeds answer 403.

### License check-in (machine route, ADR-006)

`POST /agent/check-in`, JSON, strict (unknown keys and wrong types answer 422, nothing is coerced), 30 per minute
per IP:
```json
{ "v": 1, "customerId": "<license sub, lowercase uuid>", "installId": "<install id, lowercase uuid>",
  "licenseId": "<license jti in force, 1 to 80 characters, no |>", "sentAt": "2026-12-10T08:00:00Z",
  "nonce": "<base64 of 16 random bytes, 24 characters>", "signature": "<base64 Ed25519, 88 characters>" }
```
`signature` is the install key's signature over the UTF-8 bytes of
`adpi-checkin/v1|{customerId}|{installId}|{licenseId}|{sentAt}|{nonce}` (the strings exactly as sent).

Checks, in order: unknown customer or unknown or revoked install 401 (logged, not audited); signature 401
(audited `check_in_refused`); `sentAt` not an ISO time with a zone, or more than 10 minutes from the CMS clock 422
(audited); no signing key 503. Otherwise 200, for active and suspended customers alike:
```json
{ "lease": "<jwt>", "status": "active", "leaseExpiresAt": "2026-12-17T08:00:00Z",
  "nextCheckInAt": "2026-12-10T09:00:00Z" }
```
The lease is an EdDSA JWT signed with the license key, `iss` `vividnexus-cms`, `aud` `adpi-lease`, claims `sub`
(customer id), `jti` (new per lease), `iat`, `exp` (`iat` + `LEASE_DAYS` days), `installId`, `licenseId` and `nonce`
(echoed) and `status` (`active` or `suspended`). `nextCheckInAt` is now + `CHECK_IN_MINUTES`. A change of lease
status for the install (first check-in included) is audited as `lease_status_changed` `{ installId, from, to }`.

## Staff

| Method | Path | Body | Permission | Answer |
|---|---|---|---|---|
| GET | `/staff` | `page`, `pageSize` | `ACCESS:STAFF:VIEW` | page of `Staff` |
| POST | `/staff` | `{ email, name, roleId, currentPassword }` | `ACCESS:STAFF:MANAGE` and `ACCESS:USERS:ASSIGN` | 201 `{ user: Staff, temporaryPassword }` (shown once); 409 email taken |
| PATCH | `/staff/{id}` | `{ name?, isActive? }` | `ACCESS:STAFF:MANAGE` | `Staff`; 400 when deactivating yourself |
| POST | `/staff/{id}/reset-password` | | `ACCESS:STAFF:MANAGE` | `{ temporaryPassword }`; ends their sessions |
| POST | `/staff/{id}/reset-2fa` | | `ACCESS:STAFF:MANAGE` | `Staff`; they enroll again at next sign-in; ends their sessions |
| PUT | `/staff/{id}/role` | `{ roleId, currentPassword }` | `ACCESS:USERS:ASSIGN` | `Staff`; ends their sessions |

`Staff`: `{ id, email, name, roleId, role, roleLabel, isActive, totpEnabled, mustChangePassword, lastSignInAt,
createdAt }`. `role` is the system role key or null for a custom role.

Access rules (ADR-007), each refused with its message: `currentPassword` wrong 400; a role or permission the caller
does not hold, or a person or role as senior as the caller's own, 403; your own role 403; the last active Super
Admin 409. Every change, and every staff action, applies only to people less senior than the caller (Super Admin:
everyone but themselves). Routes that take `currentPassword` allow 10 calls a minute per IP.

## Roles (ADR-007)

| Method | Path | Body | Permission | Answer |
|---|---|---|---|---|
| GET | `/access/catalogue` | | `ACCESS:ROLES:VIEW` | `[{ key, label, group, description }]` |
| GET | `/access/roles` | | `ACCESS:ROLES:VIEW` | `Role[]`, most senior first |
| GET | `/access/roles/{id}` | | `ACCESS:ROLES:VIEW` | `Role`; 404 |
| POST | `/access/roles` | `{ name (2-50), description? (max 200), permissions: string[] (catalogue keys, at least one), currentPassword }` | `ACCESS:ROLES:MANAGE` | 201 `Role`; 409 name taken (case ignored) |
| PATCH | `/access/roles/{id}` | any of `name`, `description`, `permissions`, plus `currentPassword` | `ACCESS:ROLES:MANAGE` | `Role`; a permission change ends its holders' sessions |
| POST | `/access/roles/{id}/delete` | `{ currentPassword }` | `ACCESS:ROLES:MANAGE` | `null`; 409 while anyone holds it |

`Role`: `{ id, key, name, description, permissions, priority, isSystem, isLocked, staffCount }`. Refusals: `*` or a
permission the caller lacks 403; an unknown key 400; Super Admin 409 (locked); renaming or deleting a system role
409; the caller's own role, or one as senior as theirs, 403. Delete is a POST because it carries the password.

## Audit (`AUDIT:LOGS:VIEW`)

`GET /audit` with `page`, `pageSize`, `customerId?`, `action?` gives a page of
`{ id, at, action, actor: { id, name } | null, customerId: number | null, customerName: string | null, detail: object }`,
newest first. Actions include `sign_in_succeeded`, `sign_in_failed`, `totp_enrolled`, `customer_created`,
`customer_updated`, `license_issued`, `license_downloaded`, `staff_created`, `staff_updated`,
`staff_password_reset`, `staff_2fa_reset`, `staff_role_changed` (`before`/`after` role), `role_created`,
`role_updated` and `role_deleted` (`before`/`after` name, description and permissions), `enrollment_code_created`, `install_enrolled`, `install_revoked`,
`feed_received`, `feed_refused`, `feed_opened`, `check_in_refused`, `lease_status_changed`.

## Health

`GET /health` (no sign-in): `{ status: "ok" }`.
