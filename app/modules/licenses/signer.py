"""Signs licenses with VividNexus's Ed25519 key (ADR-004). ADPI on-prem holds only the public half and verifies
offline (ADPI ADR-006), so the token format here must match ADPI's `app/modules/license/token.py`.

Two places for the private key, one token format (ADR-008):
- `FileSigner`: a PEM file (LICENSE_SIGNING_KEY_FILE, mounted read-only). Tests and the quick local start.
- `OpenBaoSigner`: the key lives in OpenBao's Transit engine and never leaves it; only the bytes to sign go there.
`LicenseSigner` builds the JWT the same way for both; a subclass only signs bytes and gives the public key.
"""
import hashlib
import json
from functools import cached_property
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from jwt.utils import base64url_encode

from app.core.openbao import OpenBaoClient

ALGORITHM = "EdDSA"
ISSUER = "vividnexus-cms"
AUDIENCE = "adpi-onprem"
LEASE_AUDIENCE = "adpi-lease"
OPENBAO_KEY_NAME = "license-signing"
# Same header bytes PyJWT writes, so tokens look exactly as before the move to OpenBao.
_HEADER = base64url_encode(json.dumps({"alg": ALGORITHM, "typ": "JWT"}, separators=(",", ":"),
                                      sort_keys=True).encode())


class LicenseSigner:
    def _sign(self, data: bytes) -> bytes:
        raise NotImplementedError

    def _public_raw(self) -> bytes:
        raise NotImplementedError

    @cached_property
    def public_key_pem(self) -> str:
        public = Ed25519PublicKey.from_public_bytes(self._public_raw())
        return public.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    @cached_property
    def fingerprint(self) -> str:
        digest = hashlib.sha256(self._public_raw()).hexdigest()
        return ":".join(digest[i:i + 4] for i in range(0, 32, 4))   # first 128 bits, grouped

    def sign(self, claims: dict) -> str:
        return self.sign_for(AUDIENCE, claims)

    def sign_for(self, audience: str, claims: dict) -> str:
        """Same key and issuer, another audience (ADR-006): a lease (`adpi-lease`) can never pass as a license
        (`adpi-onprem`) and a license never as a lease, because ADPI checks the audience exactly."""
        payload = base64url_encode(json.dumps({**claims, "iss": ISSUER, "aud": audience},
                                              separators=(",", ":")).encode())
        signing_input = _HEADER + b"." + payload
        return (signing_input + b"." + base64url_encode(self._sign(signing_input))).decode()


class FileSigner(LicenseSigner):
    def __init__(self, private_key: Ed25519PrivateKey):
        self._key = private_key

    @classmethod
    def from_file(cls, path: Path) -> "FileSigner":
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise RuntimeError(f"{path} is not an Ed25519 private key.")
        return cls(key)

    def _sign(self, data: bytes) -> bytes:
        return self._key.sign(data)

    def _public_raw(self) -> bytes:
        return self._key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class OpenBaoSigner(LicenseSigner):
    """The public key is read on first use, not at start, so the API starts even while OpenBao is sealed."""

    def __init__(self, client: OpenBaoClient, key_name: str = OPENBAO_KEY_NAME):
        self._client = client
        self._key_name = key_name

    def _sign(self, data: bytes) -> bytes:
        return self._client.sign(self._key_name, data)

    def _public_raw(self) -> bytes:
        return self._client.public_key(self._key_name)


def load_signer(path: Path | None) -> LicenseSigner | None:
    """None when no key is configured: issuing then answers 503, the rest of the CMS works."""
    if path is None:
        return None
    if not path.is_file():
        raise RuntimeError(f"LICENSE_SIGNING_KEY_FILE points to {path}, which does not exist.")
    return FileSigner.from_file(path)
