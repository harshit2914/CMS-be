# Architecture decision records

One decision per ADR: context, options, decision, consequences. Write one before building anything hard to undo.
Numbered in order, never reused. An accepted ADR is superseded by a new one, not edited. Same rules as ADPI-be.

| ADR | Title | Status |
|---|---|---|
| [001](001-tenancy-row-level-security.md) | Multi-tenancy with PostgreSQL row-level security | Proposed |
| [002](002-database-roles-and-migrations.md) | Database roles and migrations | Proposed |
| [003](003-staff-sign-in-two-step.md) | Staff sign-in: password plus authenticator code | Proposed |
| [004](004-license-signing.md) | Signing ADPI licenses | Proposed |
| [005](005-feeds-envelope.md) | Feeds from ADPI: envelope, enrollment, storage | Proposed |
| [006](006-license-check-in-and-lease.md) | License check-in and lease | Proposed |
| [007](007-staff-roles-and-permissions.md) | Staff roles and permissions | Proposed |
| [008](008-keys-in-openbao.md) | Keys in OpenBao | Proposed |

Related: ADPI-be ADR-001 (on-prem ADPI, SaaS CMS) and ADR-006 (license agent); [threat model](../security/THREAT_MODEL.md).
