# ADR-008: Keys in OpenBao

- Status: Proposed
- Date: 16 Dec 2026
- Deciders: Sprint 4 owner
- Related: ADPI-be ADR-001 (no managed components, keys in OpenBao); ADR-004 (license signing); ADR-005 (feeds
  envelope, root key); Sprint 4 plan Part 6.2

## Context

- The CMS holds two keys that matter more than anything else on the server:
  - the **license signing key** (Ed25519, ADR-004). Whoever holds it can issue a license for any customer.
  - the **feed root key** (32 bytes, ADR-005). It wraps every customer's feed key, so whoever holds it can open every
    customer's feeds.
- Today both are files on the server's disk (`LICENSE_SIGNING_KEY_FILE`, `FEED_ROOT_KEY_FILE`, chmod 400, mounted
  read-only). Anyone who reads the disk, a backup of it or the container gets the keys and can use them anywhere,
  with no log.
- The plan (Sprint 4, encryption) and ADPI-be ADR-001 say the VividNexus root lives in OpenBao, unsealed with Shamir
  shares, read only by the Super Admin path with every decryption logged. ADR-001 also rules out managed services
  (no KMS), so the key store must be self-hosted.

## Options considered

1. **Keep the files.** Simple, but a copied file is a copied key, and nothing records its use.
2. **Store the files in OpenBao's key-value store and load them at start.** The keys still sit in the API's memory
   and can be exported. It is only a safer place for the file, not a different model.
3. **OpenBao Transit engine (chosen).** The keys are created or imported into OpenBao and never leave it. The CMS
   sends data and gets back a signature or ciphertext. This is the standard "encryption as a service" pattern.

## Decision

- **Engine.** OpenBao (open-source, Linux Foundation fork of Vault) with the Transit secrets engine.
- **License signing.** Transit key `license-signing`, type `ed25519`, created by **importing** the current key once,
  so its public key and fingerprint stay the same and every license ADPI already holds keeps verifying. The CMS
  builds the JWT header and payload itself and asks `transit/sign/license-signing` for the signature. The token is
  byte-for-byte the format ADR-004 defines.
- **Feed root key.** Transit key `feed-root`, type `aes256-gcm96`, `derived=true`. Each wrap and unwrap passes the
  context `customer-feed-key/v1|<customer public id>` (today's `wrap_context`), so a wrapped key only opens for the
  customer it was made for, as it does now. Existing wrapped keys are re-wrapped once by a script, which also updates
  `root_key_id`.
- **Non-exportable.** Neither key is marked exportable, and plaintext backup is off. Nobody, including the CMS,
  can read them out.
- **CMS access.** The API signs in with AppRole: `role_id` in the environment, `secret_id` in a file (chmod 400,
  mounted read-only). Its policy allows only:
  - `transit/sign/license-signing`
  - reading `transit/keys/license-signing` (for the public key)
  - `transit/encrypt/feed-root` and `transit/decrypt/feed-root`

  It cannot export, rotate, delete or configure anything. Tokens are short-lived and renewed.
- **Unseal.** Shamir shares. Production: 3 shares, any 2 unseal (threat model T-54). Who holds them is decided by
  the team and recorded outside the repo. Development: 1 share, threshold 1. `bao operator rekey` changes the split
  later without touching the keys. OpenBao starts sealed after every restart, and people unseal
  it by hand. There is no auto-unseal, because that would need a managed KMS.
- **When sealed or unreachable.** Issuing a license and opening a feed answer 503 (as a missing key file does today).
  Sign-in, customers, receiving feeds (stored unopened) and everything else keep working.
- **Network.** OpenBao runs as a container on the CMS's private Docker network, with no published port and storage
  on a local volume (integrated `raft`). The listener is plain HTTP inside that network on dev. Production turns on
  TLS for the listener (OpenBao's hardening guide), and the API then checks OpenBao's certificate.
- **Audit.** OpenBao's file audit device is on, so every sign and decrypt is logged with the AppRole that made it,
  next to the CMS's own audit trail (`FEED_OPENED` with the reason).
- **Switch.** `KEY_BACKEND=file|openbao`. `file` stays for tests and the quick local start, and `openbao` is used on
  every server. Only `licenses/signer.py` and `feeds/vault.py` change. Callers keep using `sign_for`, `wrap`,
  `unwrap`, `key_id`, `public_key_pem` and `fingerprint`.
- **Out of scope.** `JWT_SECRET`, `TOTP_ENCRYPTION_KEY` and database passwords stay in `.env` for now. They can move
  to OpenBao's key-value store later, in their own ADR.

## Consequences

- A copy of the disk, a backup or the container no longer gives the signing or root key. An attacker would need a
  running, unsealed OpenBao and the CMS's AppRole, and every use is logged.
- After a server restart, licenses cannot be issued and feeds cannot be opened until people with 2 shares unseal
  OpenBao. The runbook (PLAYBOOK) says who to call.
- OpenBao's data (its volume) and the unseal shares must be backed up. Losing all of them loses both keys:
  - every ADPI install then needs a new release with a new public key
  - every stored feed becomes unreadable

  This is the same risk as losing today's key files, but now there are more pieces to keep.
- One more container to patch and watch. The OpenBao image version is pinned and updated like the others.
- Rotating `feed-root` becomes a Transit `rotate` plus `rewrap`, with no downtime. Rotating `license-signing` still
  needs a new ADPI release (ADR-004).
