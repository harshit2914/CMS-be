"""Signs licenses with VividNexus's Ed25519 key (ADR-004). ADPI on-prem holds only the public half and verifies
offline (ADPI ADR-006), so the token format here must match ADPI's `app/modules/license/token.py`.

The private key is a PEM file today (LICENSE_SIGNING_KEY_FILE, mounted read-only). Part 6 moves it into OpenBao so it
never sits on disk; only this module changes then.
"""
import hashlib
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ALGORITHM = "EdDSA"
ISSUER = "vividnexus-cms"
AUDIENCE = "adpi-onprem"
LEASE_AUDIENCE = "adpi-lease"


class LicenseSigner:
    def __init__(self, private_key: Ed25519PrivateKey):
        self._key = private_key
        public = private_key.public_key()
        self.public_key_pem = public.public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        digest = hashlib.sha256(raw).hexdigest()
        self.fingerprint = ":".join(digest[i:i + 4] for i in range(0, 32, 4))   # first 128 bits, grouped

    @classmethod
    def from_file(cls, path: Path) -> "LicenseSigner":
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise RuntimeError(f"{path} is not an Ed25519 private key.")
        return cls(key)

    def sign(self, claims: dict) -> str:
        return self.sign_for(AUDIENCE, claims)

    def sign_for(self, audience: str, claims: dict) -> str:
        """Same key and issuer, another audience (ADR-006): a lease (`adpi-lease`) can never pass as a license
        (`adpi-onprem`) and a license never as a lease, because ADPI checks the audience exactly."""
        return jwt.encode({**claims, "iss": ISSUER, "aud": audience}, self._key, algorithm=ALGORITHM)


def load_signer(path: Path | None) -> LicenseSigner | None:
    """None when no key is configured: issuing then answers 503, the rest of the CMS works."""
    if path is None:
        return None
    if not path.is_file():
        raise RuntimeError(f"LICENSE_SIGNING_KEY_FILE points to {path}, which does not exist.")
    return LicenseSigner.from_file(path)
