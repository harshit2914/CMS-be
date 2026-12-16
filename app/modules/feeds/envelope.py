"""The feed envelope, version 1 (ADR-005): reference implementation of both sides.

`seal` is what ADPI on-prem does (ADPI-be keeps a copy in `app/modules/cms_sync/envelope.py`; the two must stay
byte-for-byte compatible, which both repositories' tests check against the same rules). `verify_signature` and
`open_payload` are what the CMS does.
"""
import base64
import gzip
import hashlib
import io
import json
import os
import zlib
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = 1
ALGORITHM = "X25519-HKDF-SHA256+A256GCM"
COMPRESSION = "gzip"
WRAP_INFO = b"adpi-feed/v1 key-wrap"
ENROLL_CONTEXT = "adpi-enroll/v1"
CHECK_IN_CONTEXT = "adpi-checkin/v1"
MAX_PLAINTEXT_BYTES = 64 * 1024 * 1024       # an opened feed may not inflate past this (gzip bomb guard)


class EnvelopeError(ValueError):
    """The envelope is malformed, forged, or cannot be opened. The message says which, never with key material."""


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def b64d(text: str, name: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except (ValueError, TypeError) as exc:
        raise EnvelopeError(f"{name} is not base64") from exc


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def aad(feed_id: str, customer_id: str, kind: str, schema_version: int) -> bytes:
    return f"adpi-feed/v1|{feed_id}|{customer_id}|{kind}|{schema_version}".encode()


def raw_public(key: X25519PublicKey | Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id(customer_public_raw: bytes) -> str:
    return hashlib.sha256(customer_public_raw).hexdigest()[:16]


def enroll_message(customer_id: str, install_public_key_b64: str) -> bytes:
    return f"{ENROLL_CONTEXT}|{customer_id}|{install_public_key_b64}".encode()


def check_in_message(customer_id: str, install_id: str, license_id: str, sent_at: str, nonce: str) -> bytes:
    """What the install key signs for a check-in (ADR-006). The exact strings as sent, so both sides build the same
    bytes without parsing anything first."""
    return f"{CHECK_IN_CONTEXT}|{customer_id}|{install_id}|{license_id}|{sent_at}|{nonce}".encode()


def _kek(shared: bytes, ephemeral_raw: bytes, customer_raw: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=ephemeral_raw + customer_raw, info=WRAP_INFO).derive(shared)


def _iso_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# ---------- the ADPI side ----------

def seal(payload: dict, *, customer_id: str, install_id: str, kind: str, schema_version: int, usage: dict,
         customer_public_raw: bytes, install_key: Ed25519PrivateKey, feed_id: str | None = None,
         created_at: str | None = None) -> dict:
    feed_id = feed_id or str(uuid.uuid4())
    binding = aad(feed_id, customer_id, kind, schema_version)
    data_key, data_nonce, wrap_nonce = AESGCM.generate_key(bit_length=256), os.urandom(12), os.urandom(12)
    ciphertext = AESGCM(data_key).encrypt(data_nonce, gzip.compress(canonical(payload)), binding)
    ephemeral = X25519PrivateKey.generate()
    ephemeral_raw = raw_public(ephemeral.public_key())
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(customer_public_raw))
    wrapped = AESGCM(_kek(shared, ephemeral_raw, customer_public_raw)).encrypt(wrap_nonce, data_key, binding)
    header = {
        "v": VERSION, "feedId": feed_id, "customerId": customer_id, "installId": install_id, "kind": kind,
        "schemaVersion": schema_version, "createdAt": created_at or _iso_now(), "usage": usage,
        "encryption": {"alg": ALGORITHM, "keyId": key_id(customer_public_raw), "ephemeralPublicKey": b64e(ephemeral_raw),
                       "wrapNonce": b64e(wrap_nonce), "wrappedKey": b64e(wrapped), "dataNonce": b64e(data_nonce),
                       "compression": COMPRESSION},
        "ciphertextSha256": hashlib.sha256(ciphertext).hexdigest(), "ciphertextBytes": len(ciphertext),
    }
    return {"header": header, "ciphertext": b64e(ciphertext), "signature": b64e(install_key.sign(canonical(header)))}


# ---------- the CMS side ----------

@dataclass(frozen=True)
class Checked:
    header: dict
    ciphertext: bytes


def verify_signature(envelope: dict, install_public_raw: bytes) -> Checked:
    """Signature over the header, and the ciphertext matches the header. Does not open anything."""
    header = envelope["header"]
    try:
        Ed25519PublicKey.from_public_bytes(install_public_raw).verify(b64d(envelope["signature"], "signature"),
                                                                      canonical(header))
    except (InvalidSignature, ValueError) as exc:
        raise EnvelopeError("the signature does not match the install's key") from exc
    ciphertext = b64d(envelope["ciphertext"], "ciphertext")
    if len(ciphertext) != header["ciphertextBytes"] or hashlib.sha256(ciphertext).hexdigest() != header[
            "ciphertextSha256"]:
        raise EnvelopeError("the ciphertext does not match its header")
    return Checked(header, ciphertext)


def open_payload(header: dict, ciphertext: bytes, customer_private: X25519PrivateKey) -> dict:
    """Unwrap the data key with the customer's key, decrypt, inflate (bounded) and parse."""
    encryption = header["encryption"]
    if encryption.get("alg") != ALGORITHM or encryption.get("compression") != COMPRESSION:
        raise EnvelopeError("unknown encryption or compression")
    binding = aad(header["feedId"], header["customerId"], header["kind"], header["schemaVersion"])
    customer_raw = raw_public(customer_private.public_key())
    ephemeral_raw = b64d(encryption["ephemeralPublicKey"], "ephemeralPublicKey")
    try:
        shared = customer_private.exchange(X25519PublicKey.from_public_bytes(ephemeral_raw))
        data_key = AESGCM(_kek(shared, ephemeral_raw, customer_raw)).decrypt(
            b64d(encryption["wrapNonce"], "wrapNonce"), b64d(encryption["wrappedKey"], "wrappedKey"), binding)
        compressed = AESGCM(data_key).decrypt(b64d(encryption["dataNonce"], "dataNonce"), ciphertext, binding)
    except (InvalidTag, ValueError) as exc:
        raise EnvelopeError("the keys do not open it (wrong customer key or changed data)") from exc
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
            plain = stream.read(MAX_PLAINTEXT_BYTES + 1)
    except (OSError, EOFError, zlib.error) as exc:          # BadGzipFile is an OSError
        raise EnvelopeError("its compressed content is broken") from exc
    if len(plain) > MAX_PLAINTEXT_BYTES:
        raise EnvelopeError("it inflates past the size limit")
    try:
        payload = json.loads(plain)
    except ValueError as exc:
        raise EnvelopeError("its content is not JSON") from exc
    if not isinstance(payload, dict):
        raise EnvelopeError("its content is not a JSON object")
    return payload
