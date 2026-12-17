# Cloud CMS threat model

Scope: the CMS API (this repository) and its database. The web app (CMS-fe) and the hosting (Part 6) add their
own entries. IDs start with C- so they never clash with ADPI's T- entries.

| ID | Threat | Today | Status | Next |
|---|---|---|---|---|
| C-01 | A Super Admin password is phished or reused, and the attacker issues licenses | Second step with an authenticator code; codes single use; secret encrypted at rest (ADR-003) | Mitigated | Passkeys (WebAuthn) later |
| C-02 | Password or code guessed online | 5 per minute per IP on sign-in, 10 on codes; lockout doubling to 30 minutes after 5 failures; same answer for every refusal | Mitigated | Keep |
| C-03 | One customer's rows reach another (bug or missing filter) | Row-level security, forced, on every tenant table; app role cannot bypass it; test fails on an unclassified table (ADR-001) | Mitigated | Feed tables (7) get the policy |
| C-04 | SQL injection or a bug changes the schema or lifts RLS | App connects as `cms_app`: no DDL, no BYPASSRLS; migrations only as the owner in a separate step (ADR-002); ruff S608 | Mitigated | Keep |
| C-05 | Audit trail edited to hide an action | `cms_app` may only insert and read `audit_event`; no password, code, secret or token is ever written to it | Mitigated | Ship the trail to a log store (6) |
| C-06 | License signing key stolen: anyone can make licenses | PEM file, mounted read-only, git-ignored, never returned by the API. Built: OpenBao Transit signing, key imported non-exportable, API policy sign-only (ADR-008) | Partial | Run PLAYBOOK Part H on each server, then delete the file |
| C-07 | Session token stolen from the browser | Access token in memory only, 15 minutes; refresh in HttpOnly SameSite=Strict cookie, rotated, reuse revokes the sign-in; 1-day sessions | Mitigated | Keep |
| C-08 | CSRF on the cookie routes | Refresh and sign-out need the `X-Requested-With: vividnexus-cms` header and an allowed Origin | Mitigated | Keep |
| C-09 | A leaver keeps access | Deactivating ends their sessions at once (token version, sessions revoked) | Mitigated | Keep |
| C-10 | An old license is reissued to stretch a customer | Issue refuses an end before the license in force; ADPI refuses it too | Mitigated | Keep |
| C-11 | API docs map every route for an attacker | `/docs` off unless `API_DOCS_ENABLED=true` (only local compose) | Mitigated | Keep |
| C-12 | Clickjacking or response caching of customer data | `X-Frame-Options: DENY`, `Cache-Control: no-store`, `nosniff`, HSTS on every answer | Mitigated | CSP on the web app |
| C-13 | Feed root key stolen with the database: every customer's feeds open | Root key file mounted read-only, git-ignored, never returned; customer keys stored wrapped with the customer bound as context (ADR-005) | Partial | Built: OpenBao Transit `feed-root`, 2-of-3 Shamir unseal, every decrypt in OpenBao's audit log (ADR-008). Next: run PLAYBOOK Part H |
| C-14 | Forged or replayed feed for a customer | Only an install enrolled with a one-time code (proof of its key) is accepted; header signature checked; revoked installs refused; feed id unique (409); age window 35 days (ADR-005) | Mitigated | Keep |
| C-15 | Staff read a customer's feed without a trace | Listing shows headers only; opening needs `feeds:decrypt` and a reason, and is audited (ADR-005) | Mitigated | Keep |
| C-16 | Enrollment code stolen and used to link a fake install | 24 hours, one use, hashed at rest, a new code cancels the old; enrolling is audited and the install shows on the customer, revocable | Mitigated | Keep |
| C-17 | A suspended (unpaid) customer keeps full use of ADPI until the license ends | Licenses with check-in carry `leaseDays`; ADPI checks in hourly and gets a signed lease, `suspended` turns it read-only within about an hour, no fresh lease for `LEASE_DAYS` days does too (ADR-006) | Partial | Offline licenses stay date-only; keep them short |
| C-18 | A fake server or network attacker stops a paying customer's ADPI (denial of service) | Only a lease signed with the license key can suspend; a plain 403, an error or silence never does; a lease has its own audience and echoes the install's nonce, so neither a license nor an older or another install's lease can stand in (ADR-006) | Mitigated | Keep |
| C-19 | A replayed or forged check-in, or one customer's install checking in as another | Install signature over every field; `sentAt` within 10 minutes; install looked up inside the named customer's scope; unknown installs logged, not audited (no audit flood); 30 per minute per IP (ADR-006) | Mitigated | Keep |
| C-20 | The customer's server owner, with root, patches ADPI to ignore the lease | Accepted: on-prem code on hardware we do not control can always be changed; contract and audit cover it | Accepted | Keep |
