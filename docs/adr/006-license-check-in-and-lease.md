# ADR-006: License check-in and lease

- Status: Proposed
- Date: 11 Dec 2026
- Deciders: Sprint 4 owner
- Related: ADR-004 (license signing), ADR-005 (installs and feeds); ADPI-be ADR-006 (license agent), ADPI-be ADR-008
  (license check-in and lease, the ADPI side of this decision)

## Context

- ADPI runs on the customer's own servers and checks its license offline: a signed token with an end date and grace
  days (ADR-004). The CMS never connects to an install; only the install calls out (ADR-005).
- Suspending a customer in the CMS (for example, an unpaid invoice) stopped new licenses, enrollment and feeds, but
  the ADPI already running kept full use until the license end date plus grace, which can be years away.
- Whatever stops an install must not be something a fake server or a network attacker can produce, or anyone who
  can answer for the CMS host could switch off a paying customer.
- Some customers are air-gapped and can never reach the CMS.

## Options considered

1. **Plain refusal (403) on a check-in or feed when suspended.** Rejected: an unsigned answer can come from anyone
   on the path or a fake CMS, so ADPI would have to obey a denial of service, or ignore it and gain nothing.
2. **Only short licenses (for example monthly), reissued while the customer pays.** Rejected as the only measure:
   every renewal is manual work for both sides, a lapse locks a paying customer, and a suspension still waits for
   the current license to run out. Still the right tool for air-gapped customers.
3. **Hourly signed check-in with a short lease and a signed status (chosen).** The install signs a check-in; the CMS
   answers with a lease signed by the license key that says `active` or `suspended` and lasts a few days.

## Decision

- **License.** Issuing takes `requiresCheckIn` (default true). When true the license carries `leaseDays` (CMS setting
  `LEASE_DAYS`, default 7, allowed 1 to 30) and the license row stores `requires_check_in`. When false the license has
  no `leaseDays` and ADPI behaves exactly as before. Licenses issued before this decision have no claim and are
  stored with `requires_check_in = false` (migration 0004).
- **Check-in.** `POST /api/v1/agent/check-in` with `{ v, customerId, installId, licenseId, sentAt, nonce, signature }`,
  strict JSON. The install key signs `adpi-checkin/v1|{customerId}|{installId}|{licenseId}|{sentAt}|{nonce}`. The CMS
  checks, in order: the install is known and not revoked inside the named customer's scope (else 401, logged, not
  audited); the signature (401, audited `check_in_refused`); `sentAt` is a zoned ISO time within 10 minutes of the
  CMS clock (422, audited); the signing key is present (503). Limit 30 per minute per IP.
- **Lease.** An EdDSA JWT with the license signing key and the same issuer, but audience `adpi-lease`, so a lease is
  never accepted as a license and a license never as a lease. Claims: `sub`, `jti` (new per lease), `iat`, `exp`
  (`iat` + `LEASE_DAYS` days), `installId`, `licenseId` and `nonce` (echoed from the request) and `status`
  (`active` or `suspended`). A suspended customer gets a 200 with a signed `suspended` lease, never a 403. The answer
  also carries `leaseExpiresAt` and `nextCheckInAt` (now + `CHECK_IN_MINUTES`, default 60, allowed 5 to 1440).
- **Bookkeeping.** Every accepted check-in stores `last_check_in_at`, `lease_status` and `lease_expires_at` on the
  install and copies `lastCheckInAt` and `leaseStatus` into the customer's install summary. The audit trail gets
  `lease_status_changed` `{ installId, from, to }` only when the status differs from the stored one (first check-in,
  active to suspended, suspended to active), not every hour.
- **ADPI** (ADPI-be ADR-008): verifies the lease, keeps it only if it answers the nonce it just sent and is not older
  than the stored one, turns read-only on `suspended`, and turns read-only when no fresh lease arrived within
  `leaseDays`. A failure (refusal, network, bad lease) never counts as a suspension; the lease simply runs down.

## Consequences

- A suspended customer turns read-only at the next check-in (about an hour); data is never deleted, and
  reactivating restores normal use at the following check-in.
- A blocked network, a revoked install or a CMS outage turns ADPI read-only after `LEASE_DAYS` days. The CMS must stay
  available and its signing key must stay usable; lengthening `LEASE_DAYS` trades this risk against slower effect of
  an install that stopped checking in.
- Air-gapped customers get licenses without check-in; for them suspension still waits for the license end, so they
  should get short licenses.
- The signing key now also signs leases every hour per install, so it must be online for the API (Part 6 moves it to
  OpenBao transit signing; this decision does not change that plan).
- Accepted limit: the owner of the customer's server, with root, can patch ADPI's code to ignore leases. On-prem
  software on hardware we do not control cannot prevent that; the contract and the audit trail cover it.
- Changing the request, the signed message or the lease claims is a contract change for both repositories; the
  tests in `tests/test_check_in.py` hold the CMS side to it.
