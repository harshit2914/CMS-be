# ADR-004: Signing ADPI licenses

- Status: Proposed
- Date: 10 Dec 2026
- Deciders: Sprint 4 owner
- Related: ADPI ADR-006 (license agent); ADR-001

## Context

ADPI on-prem verifies licenses offline with a public key it ships with (ADPI ADR-006). The CMS is where VividNexus
staff issue them, so the CMS holds the private key and must produce exactly the token ADPI accepts.

## Decision

- JWT, `EdDSA` (Ed25519), `iss` `vividnexus-cms`, `aud` `adpi-onprem`; claims `sub` (the customer's random
  `public_id`), `jti` (license id), `iat`, `exp` (end of the chosen day, UTC), `customerName`, `graceDays`, `seats`,
  `systems` (`app/modules/licenses/signer.py`). `tests/test_licenses.py` verifies issued tokens with ADPI's exact
  rules.
- Rules at issue, same as ADPI's at install: the customer is active; valid-until after today and at most 3 years
  ahead; not before the license in force; 0 to 90 grace days; 1 to 10,000 seats; known system types, once each.
- Each issue is a row in `license` (a tenant table) with the token, so it can be downloaded again; both are audited
  (the token itself never is).
- The private key is a PEM file today (`LICENSE_SIGNING_KEY_FILE`, mounted read-only); `GET /licenses/signing-key`
  shows the public key and its fingerprint for the ADPI build. Without a key, issuing answers 503.

## Consequences

- Part 6 moves the key into OpenBao (transit signing), so the private key is never on disk; only `signer.py`
  changes.
- Rotating the key needs a new ADPI release with the new public key; licenses signed by the old key stop
  verifying on installs that took the new key.
- A license cannot be revoked once given (offline by design); the shortest sensible term and the grace period are
  the controls.
