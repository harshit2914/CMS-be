# ADR-005: Feeds from ADPI: envelope, keys and enrollment

- Status: Proposed
- Date: 10 Dec 2026
- Deciders: Sprint 4 owner (enrollment code, plain usage counts, air-gapped file later: decided 10 Dec 2026)
- Related: ADPI MVP plan pages 28 to 29; ADR-001, ADR-004; ADPI-be ADR-001, ADR-006, ADR-007

## Context

- Every `syncIntervalDays` (default 30) each customer's ADPI sends the CMS four records: customer profile, silo
  metadata (with run metrics), insights and actions, and an about-1% Product Memory sample. Raw data, mappings, join
  keys and the full Product Memory never leave the customer.
- The plan's vault: each upload encrypted on-prem with a fresh AES-256-GCM data key; that key locked by the
  customer's key; customer keys locked by a root key in OpenBao, unsealed by split shares. Reading only from the
  Super Admin panel, every decryption logged. In transit: TLS plus signed payloads. Only the customer side calls.
- Pricing counts connected systems and insights generated or adopted, without opening the feeds.

## Decision

### Keys

| Key | Kind | Where | Does |
|---|---|---|---|
| Data key | AES-256-GCM, random per feed | made on-prem, never stored plain | encrypts one feed |
| Customer feed key | X25519 key pair, one per customer | private half in the CMS, wrapped by the root key (`customer_key`, a tenant table); public half in every license as the `feedKey` claim | wraps data keys; ADPI can lock a feed but never open one |
| Root key | AES-256-GCM key | CMS, `FEED_ROOT_KEY_FILE` today; OpenBao (Part 6) | wraps customer private keys |
| Install key | Ed25519 key pair, one per ADPI install | private half on-prem (encrypted with ADPI's `METADATA_SECRET_KEY`); public half registered in the CMS | signs every envelope |

The public feed key reaches ADPI inside the signed license, so ADPI trusts it as much as the license. Older ADPI
releases ignore the extra claim.

### Enrollment (linking an install to its customer)

1. A Super Admin makes a one-time code for the customer in the CMS (`XXXX-XXXX-XXXX`, 60 random bits, 24 hours,
   only its hash stored, shown once).
2. The customer's ADPI Admin pastes it on ADPI's License page. ADPI makes its install key and calls
   `POST /api/v1/agent/enroll` with `{ customerId, code, installPublicKey, proof, adpiVersion }`; `proof` is the
   install key's signature over `adpi-enroll/v1|{customerId}|{installPublicKey}` (it holds the private half).
3. The CMS checks the code against that customer, burns it, revokes any earlier install of the customer, and
   records the new one. Answer: `{ installId, syncIntervalDays, feedKeyId }`.

A leaked license file alone cannot enroll anything.

### Envelope (version 1)

`POST /api/v1/agent/feeds`, JSON, at most 8 MiB:

```json
{
  "header": {
    "v": 1,
    "feedId": "uuid",
    "customerId": "uuid (the license sub)",
    "installId": "uuid",
    "kind": "customer_profile | silo_metadata | insights_actions | memory_sample",
    "schemaVersion": 1,
    "createdAt": "2027-01-10T02:00:00Z",
    "usage": { "connectedSystems": 4, "insightsGenerated": 12, "insightsAdopted": 3 },
    "encryption": {
      "alg": "X25519-HKDF-SHA256+A256GCM",
      "keyId": "first 16 hex of sha256(customer public key)",
      "ephemeralPublicKey": "base64",
      "wrapNonce": "base64 (12 bytes)",
      "wrappedKey": "base64",
      "dataNonce": "base64 (12 bytes)",
      "compression": "gzip"
    },
    "ciphertextSha256": "hex",
    "ciphertextBytes": 1234
  },
  "ciphertext": "base64",
  "signature": "base64 Ed25519 signature over canonical(header)"
}
```

- `canonical(x)`: `json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` as UTF-8.
- `aad` = `adpi-feed/v1|{feedId}|{customerId}|{kind}|{schemaVersion}` (UTF-8): binds both ciphertexts to the feed.
- Data: `ciphertext = AESGCM(dataKey).encrypt(dataNonce, gzip(canonical(payload)), aad)`.
- Wrap: an ephemeral X25519 key; `shared = ephemeral.exchange(customerPublic)`;
  `kek = HKDF-SHA256(shared, length 32, salt = ephemeralPublicRaw || customerPublicRaw, info = "adpi-feed/v1 key-wrap")`;
  `wrappedKey = AESGCM(kek).encrypt(wrapNonce, dataKey, aad)`.
- `usage` travels plain but signed: billing reads it without opening the feed (decided 10 Dec 2026). It holds counts
  only, never customer data.

### What the CMS checks before storing

Size and shape; the customer exists; the install is that customer's and not revoked; the signature with the
install's key; `ciphertextSha256`; `keyId` is the customer's current feed key; `createdAt` no more than 10 minutes
ahead and no more than 35 days old; `feedId` never seen (a repeat answers 409, which ADPI treats as delivered). The
CMS stores the envelope as received, without opening it, in `feed` (a tenant table), and copies `usage` and the time
onto the customer for the list. Answer: `{ feedId, receivedAt, nextDueAt }`; ADPI schedules the next sync from
`nextDueAt`, so the interval set in the CMS reaches the install.

### A suspended customer

While a customer is suspended the CMS makes no enrollment code for it, refuses enrolling (the same 400 as a wrong
code, audited) and refuses its feeds with 403 (audited) once the install's signature verifies, so no new customer data comes in and
nobody else learns the account is suspended.

### Refusals and the audit trail

A feed from an unknown customer or an unknown or revoked install proves nothing about who sent it: it is refused
with 401 and logged, not audited, so an outsider cannot fill the audit trail. Refusals tied to a known install
(bad signature, wrong key, stale, suspended) are audited. Feed IDs are unique per customer, so a repeat (409) says
nothing about another customer's feeds.
ADPI treats 403 as final for that feed; once the customer is reactivated, the next due sync sends fresh feeds.

### Reading a feed

`POST /customers/{id}/feeds/{feedId}/open` with a `reason` (`feeds:decrypt`): the CMS unwraps the customer key with
the root key, the data key with the customer key, decrypts, checks, and returns the JSON. Every open is audited
with the reason. Nothing decrypted is stored.

## Consequences

- Customer keys are made when a customer is created (and for older customers at the next license issue); a
  license issued before this ADR has no `feedKey`, so that install must get a new license to send feeds.
- Losing the root key loses every stored feed: Part 6 puts it in OpenBao with Shamir shares and a backup.
- Air-gapped installs (plan: a proposal) will carry the same envelope as a file; the receiving checks stay the same.
- Feed payload schemas are versioned (`schemaVersion`) and listed in ADPI-be ADR-007; a change of what leaves the
  customer needs a new schema version and a review (ADPI threat T-35).
