"""An in-memory stand-in for the OpenBao endpoints the CMS uses (ADR-008), served through httpx.MockTransport.

It behaves like OpenBao where the CMS depends on it:
- AppRole login gives a token; other calls need that token
- Transit `sign` uses a real Ed25519 key and answers `vault:v1:<base64>`
- `encrypt` and `decrypt` bind the context (a different context fails, as with a derived key)
- `sealed` answers 503 everywhere; `expire_tokens()` makes the next call answer 403
"""
import base64
import hashlib
import hmac
import json
import os
import secrets

import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.openbao import OpenBaoClient

ROLE_ID = "cms-api-role"
SECRET_ID = "cms-api-secret"


class FakeOpenBao:
    def __init__(self, signing_key: Ed25519PrivateKey | None = None):
        self.signing_key = signing_key or Ed25519PrivateKey.generate()
        self._root = os.urandom(32)
        self._tokens: set[str] = set()
        self.sealed = False
        self.logins = 0

    def client(self, secret_id_file) -> OpenBaoClient:
        secret_id_file.write_text(SECRET_ID)
        return OpenBaoClient("http://openbao:8200", ROLE_ID, secret_id_file, transport=httpx.MockTransport(self))

    def expire_tokens(self) -> None:
        self._tokens.clear()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if self.sealed:
            return _error(503, "Vault is sealed")
        path = request.url.path.removeprefix("/v1/")
        body = json.loads(request.content) if request.content else {}
        if path == "auth/approle/login":
            return self._login(body)
        if request.headers.get("X-Vault-Token") not in self._tokens:
            return _error(403, "permission denied")
        if path == "transit/sign/license-signing":
            signature = self.signing_key.sign(base64.b64decode(body["input"]))
            return _ok({"signature": "vault:v1:" + base64.b64encode(signature).decode()})
        if path == "transit/keys/license-signing":
            public = self.signing_key.public_key().public_bytes(serialization.Encoding.Raw,
                                                                serialization.PublicFormat.Raw)
            return _ok({"latest_version": 1, "keys": {"1": {"public_key": base64.b64encode(public).decode()}}})
        if path == "transit/encrypt/feed-root":
            nonce = os.urandom(12)
            sealed = self._aead(body["context"]).encrypt(nonce, base64.b64decode(body["plaintext"]), None)
            return _ok({"ciphertext": "vault:v1:" + base64.b64encode(nonce + sealed).decode()})
        if path == "transit/decrypt/feed-root":
            raw = base64.b64decode(body["ciphertext"].removeprefix("vault:v1:"))
            try:
                plain = self._aead(body["context"]).decrypt(raw[:12], raw[12:], None)
            except InvalidTag:
                return _error(400, "cipher: message authentication failed")
            return _ok({"plaintext": base64.b64encode(plain).decode()})
        return _error(403, "permission denied")      # anything outside the cms-api policy

    def _login(self, body: dict) -> httpx.Response:
        if (body.get("role_id"), body.get("secret_id")) != (ROLE_ID, SECRET_ID):
            return _error(400, "invalid role or secret ID")
        self.logins += 1
        token = secrets.token_hex(8)
        self._tokens.add(token)
        return httpx.Response(200, json={"auth": {"client_token": token, "lease_duration": 3600}})

    def _aead(self, context_b64: str) -> AESGCM:
        return AESGCM(hmac.new(self._root, base64.b64decode(context_b64), hashlib.sha256).digest())


def _ok(data: dict) -> httpx.Response:
    return httpx.Response(200, json={"data": data})


def _error(status: int, message: str) -> httpx.Response:
    return httpx.Response(status, json={"errors": [message]})
