# OpenBao: local setup (ADR-008)

OpenBao holds the license signing key and the feed root key. The CMS asks it to sign and to wrap or unwrap; the keys
never leave it. This page sets it up on your laptop. Servers follow the same steps in `cms-deploy/PLAYBOOK.md`, with
2 of 3 shares instead of 1.

Run the commands from `CMS-be` in cmd or PowerShell, one at a time. Image: `openbao/openbao:2.7.2`.

## What you will get, and must keep

| Item | What it is | Where it goes |
|---|---|---|
| Unseal key (1 locally; 3 on a server) | Opens OpenBao after every restart | Your password manager. Never in the repo, chat or email |
| Root token | Full admin, used only during setup | Revoked in step 7 |
| `role_id` | The CMS API's user name in OpenBao | `.env` (`OPENBAO_ROLE_ID`) |
| `secret_id` | The CMS API's password in OpenBao | `.keys-dev/openbao_secret_id` (git-ignored) |

## 1. Start it

```
docker compose up -d openbao
docker exec vnx-cms-openbao bao status
```

Expect `Initialized false` and `Sealed true`. Exit code 2 here just means "sealed".

## 2. Initialise (once)

```
docker exec vnx-cms-openbao bao operator init -key-shares=1 -key-threshold=1
```

It prints `Unseal Key 1` and `Initial Root Token` once and never again. Copy both into your password manager now.

## 3. Unseal

```
docker exec -it vnx-cms-openbao bao operator unseal
```

Paste the unseal key when asked (it is not shown). Expect `Sealed false`. Repeat this step after every restart of the
container.

## 4. Configure (once), as root

Sign in with the root token (pasted when asked):

```
docker exec -it vnx-cms-openbao sh
bao login
```

Then, in the same shell:

```
bao audit list
bao secrets enable transit
bao write -f transit/keys/feed-root type=aes256-gcm96 derived=true
bao policy write cms-api /openbao/policies/cms-api.hcl
bao auth enable approle
bao write auth/approle/role/cms-api token_policies=cms-api token_ttl=1h token_max_ttl=4h secret_id_ttl=0
```

What each line does:

| Command | Why |
|---|---|
| `audit list` | Shows `file/`: every request is logged to `/openbao/logs/audit.log` (turned on in `docker/openbao/config.hcl`) |
| `secrets enable transit` | The engine that signs and encrypts without giving keys out |
| `transit/keys/feed-root` | The feed root key. `derived=true` binds each wrap to one customer |
| `policy write cms-api` | What the API may do: sign, read the public key, encrypt, decrypt (`docker/openbao/cms-api-policy.hcl`) |
| `auth enable approle` and `role/cms-api` | The API's own login, with only that policy, tokens valid 1 hour |

The license signing key is imported in step 6, so its public key stays the same.

## 5. Credentials for the API

Still in the same shell:

```
bao read -field=role_id auth/approle/role/cms-api/role-id
bao write -f -field=secret_id auth/approle/role/cms-api/secret-id
```

- Put the first value in `.env` as `OPENBAO_ROLE_ID`.
- Save the second value into the file `.keys-dev/openbao_secret_id`, with nothing else in it.

Leave this shell open: the root token is needed once more in step 6.

## 6. Move the keys in (once)

In a second terminal, from `CMS-be`. `KEY_BACKEND` must still be `file` (the default) here.

Import the license signing key. It asks for the root token (not shown):

```
docker compose run --rm api python -m app.tools.move_keys_to_openbao import-signing-key --key-file /run/keys/license_signing_key.pem
```

Expect `Imported. Fingerprint, same as before: ...`. It must match the fingerprint on the CMS Licenses page, so every
license ADPI already holds keeps working.

Re-wrap the customers' feed keys. First a dry run, which changes nothing:

```
docker compose run --rm api python -m app.tools.move_keys_to_openbao rewrap --root-key-file /run/keys/feed_root_key
```

Then for real:

```
docker compose run --rm api python -m app.tools.move_keys_to_openbao rewrap --root-key-file /run/keys/feed_root_key --apply
```

Expect `Done: customers N, moved M, ...`. It is all or nothing: on any error nothing changes. Running it again moves
nothing (`alreadyMoved`).

## 7. Revoke the root token

Back in the first terminal (the OpenBao shell):

```
bao token revoke -self
exit
```

From now on nobody holds a root token. If one is needed again, `bao operator generate-root` makes one with the
unseal key.

## 8. Switch the API to OpenBao

In `.env` set `KEY_BACKEND=openbao` (with `OPENBAO_ROLE_ID` from step 5), then:

```
docker compose up -d api
```

Check: the Licenses page shows the same fingerprint, a new license can be issued, and a feed opens. With OpenBao
sealed both answer 503 and the rest of the CMS works.

Keep `.keys-dev/` until this check passes. On a server the key files are deleted only after a backup of OpenBao's
volume and the unseal shares exist (PLAYBOOK).

## Daily use

| Situation | Do |
|---|---|
| Laptop or Docker restarted | Step 3 (unseal). Until then, issuing licenses and opening feeds answer 503; the rest of the CMS works |
| Check state | `docker exec vnx-cms-openbao bao status` |
| Start over (local only) | `docker compose down openbao`, `docker volume rm vnx-cms_vnx-cms-openbao-data vnx-cms_vnx-cms-openbao-logs`, then step 1 |

## Checked on 16 Dec 2026 (OpenBao 2.7.2)

- Init, unseal, transit, policy and AppRole steps above run as written.
- The API's token can encrypt and decrypt with `feed-root`. A wrong customer context fails (`message authentication
  failed`). Export and delete of the key are refused (403).
- After a container restart OpenBao is sealed again. The audit log records every request.
- `import-signing-key` keeps the fingerprint, a second import is refused, tokens signed in OpenBao equal the file
  key's and verify with the old public key, and even the root token cannot export the key.
