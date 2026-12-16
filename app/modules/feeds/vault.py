"""Customer feed keys and the root key that wraps them (ADR-005).

Each customer has one X25519 key pair. Its public half goes into every license (`feedKey`), so ADPI can lock feeds
for that customer. Its private half is stored only wrapped by the root key (AES-256-GCM, bound to the customer's id),
so a copy of the database alone opens nothing.

The root key is 32 random bytes from FEED_ROOT_KEY_FILE today. Part 6 replaces `RootKey` with OpenBao (transit
encryption, unsealed by Shamir shares); the rest of the code only calls `wrap` and `unwrap`.
"""
import base64
import hashlib
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class RootKeyError(RuntimeError):
    """A wrapped key does not open with this root key (wrong key file, or the row was changed)."""


class RootKey:
    def __init__(self, key: bytes):
        if len(key) != 32:
            raise RuntimeError("The feed root key must be 32 bytes.")
        self._aead = AESGCM(key)
        self.key_id = hashlib.sha256(key).hexdigest()[:16]

    @classmethod
    def from_file(cls, path: Path) -> "RootKey":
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
    return RootKey.from_file(path)


def wrap_context(customer_public_id: str) -> str:
    return f"customer-feed-key/v1|{customer_public_id}"


def new_customer_key() -> tuple[X25519PrivateKey, bytes]:
    private = X25519PrivateKey.generate()
    return private, private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def private_raw(private: X25519PrivateKey) -> bytes:
    return private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                 serialization.NoEncryption())
