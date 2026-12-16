# ADR-003: Staff sign-in: password plus authenticator code

- Status: Proposed
- Date: 10 Dec 2026
- Deciders: Sprint 4 owner (2FA required, decided 10 Dec 2026)
- Related: ADPI ADR-002 (sessions); threat model C-01, C-02

## Context

A Super Admin can issue a license for any customer and will read every customer's encrypted sample. A leaked
password alone must not be enough.

## Options

1. Password only, with lockout (as ADPI on-prem). Too weak for an account that can act for every customer.
2. Password plus TOTP from an authenticator app. Standard, offline, no SMS provider. Chosen.
3. WebAuthn / passkeys. Strongest, phishing-resistant; more work for the MVP. A later ADR may add it.

## Decision

- Step 1 `POST /auth/login` checks the password (argon2id, same lockout and timing rules as ADPI) and returns an
  opaque challenge: random, single use, 5 minutes, only its hash stored. No session yet.
- Step 2 `POST /auth/totp` takes the challenge and a 6-digit code (RFC 6238, 30 s, one step of drift). A code is
  never accepted twice (last step stored). Wrong codes count towards the account lockout; 5 wrong codes burn the
  challenge.
- First sign-in enrolls: step 1 returns a new secret and `otpauthUri` for a QR code, kept in the challenge until the
  first code proves the app has it.
- The secret is stored only encrypted with Fernet (`TOTP_ENCRYPTION_KEY`), so a database copy alone cannot make
  codes.
- Sessions as ADPI: access token in memory (15 min), rotating refresh token in an HttpOnly, SameSite=Strict cookie
  `cms_rt` with reuse detection, CSRF header plus Origin check on refresh and sign-out. Sessions last 1 day.
- A Super Admin can reset another's 2FA (lost phone) or password; it ends their sessions and is audited. Nobody can
  do either to themselves through these routes.

## Consequences

- No recovery codes yet: a lost phone needs another Super Admin. Keep at least two.
- Changing `TOTP_ENCRYPTION_KEY` makes everyone enroll again; Part 6 moves it into OpenBao.
