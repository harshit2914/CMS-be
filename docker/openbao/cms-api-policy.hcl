# What the CMS API may do in OpenBao (ADR-008): sign licenses, read the public key, wrap and unwrap customer
# feed keys. Nothing else: no export, rotate, delete or configuration.

path "transit/sign/license-signing" {
  capabilities = ["update"]
}

path "transit/keys/license-signing" {
  capabilities = ["read"]
}

path "transit/encrypt/feed-root" {
  capabilities = ["update"]
}

path "transit/decrypt/feed-root" {
  capabilities = ["update"]
}
