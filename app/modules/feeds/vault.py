"""Customer feed keys and the root key that wraps them (ADR-005).

Each customer has one X25519 key pair. Its public half goes into every license (`feedKey`), so ADPI can lock feeds
for that customer. Its private half is stored only wrapped by the root key (AES-256-GCM, bound to the customer's id),
so a copy of the database alone opens nothing.

Two places for the root key (ADR-008); the rest of the code only calls `wrap`, `unwrap` and `key_id`:
- `FileRootKey`: 32 random bytes from FEED_ROOT_KEY_FILE. Tests and the quick local start.
- `OpenBaoRootKey`: OpenBao Transit key `feed-root` (derived), which never leaves OpenBao. The customer context
  goes in as the derivation context, so a wrapped key opens only for its own customer, as with the file key.
"""
import base64
import hashlib
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.openbao import DecryptError, OpenBaoClient

OPENBAO_KEY_NAME = "feed-root"
OPENBAO_PREFIX = "vault:"                 # OpenBao keeps Vault's ciphertext prefix


class RootKeyError(RuntimeError):
    """A wrapped key does not open with this root key (wrong key, another backend, or the row was changed)."""


class RootKey:
    key_id: str                           # stored with each wrapped key (`customer_key.root_key_id`), 16 chars at most

    def wrap(self, secret: bytes, context: str) -> str:
        raise NotImplementedError

    def unwrap(self, wrapped: str, context: str) -> bytes:
        raise NotImplementedError


class OpenBaoRootKey(RootKey):
    def __init__(self, client: OpenBaoClient, key_name: str = OPENBAO_KEY_NAME):
        self._client = client
        self._key_name = key_name
        self.key_id = f"bao:{key_name}"[:16]

    def wrap(self, secret: bytes, context: str) -> str:
        return self._client.encrypt(self._key_name, secret, context)

    def unwrap(self, wrapped: str, context: str) -> bytes:
        if not wrapped.startswith(OPENBAO_PREFIX):
            raise RootKeyError("This customer key is still wrapped by the file root key; run "
                               "scripts/move_keys_to_openbao.py.")
        try:
            return self._client.decrypt(self._key_name, wrapped, context)
        except DecryptError as exc:
            raise RootKeyError("A customer feed key does not open with OpenBao's root key.") from exc


class FileRootKey(RootKey):
    def __init__(self, key: bytes):
        if len(key) != 32:
            raise RuntimeError("The feed root key must be 32 bytes.")
        self._aead = AESGCM(key)
        self.key_id = hashlib.sha256(key).hexdigest()[:16]

    @classmethod
    def from_file(cls, path: Path) -> "FileRootKey":
        try:
            return cls(base64.b64decode(path.read_text(encoding="utf-8").strip(), validate=True))
        except (ValueError, OSError) as exc:
            raise RuntimeError(f"FEED_ROOT_KEY_FILE ({path}) does not hold a base64 32-byte key.") from exc

    def wrap(self, secret: bytes, context: str) -> str:
        nonce = os.urandom(12)
        return base64.b64encode(nonce + self._aead.encrypt(nonce, secret, context.encode())).decode()

    def unwrap(self, wrapped: str, context: str) -> bytes:
        raw = base64.b64decode(wrapped)
        try:
            return self._aead.decrypt(raw[:12], raw[12:], context.encode())
        except InvalidTag as exc:
            raise RootKeyError("A customer feed key does not open with the configured root key.") from exc


def load_root_key(path: Path | None) -> RootKey | None:
    if path is None:
        return None
    if not path.is_file():
        raise RuntimeError(f"FEED_ROOT_KEY_FILE points to {path}, which does not exist.")
    return FileRootKey.from_file(path)


def wrap_context(customer_public_id: str) -> str:
    return f"customer-feed-key/v1|{customer_public_id}"


def new_customer_key() -> tuple[X25519PrivateKey, bytes]:
    private = X25519PrivateKey.generate()
    return private, private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def private_raw(private: X25519PrivateKey) -> bytes:
    return private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                 serialization.NoEncryption())
