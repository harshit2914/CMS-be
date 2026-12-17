"""A small client for the OpenBao Transit engine (ADR-008): sign, encrypt, decrypt and read a public key.

The keys stay in OpenBao; this client only sends data and gets back a signature or ciphertext. It signs in with
AppRole (`role_id` plus a `secret_id` read from a file) and keeps the token until shortly before it expires.

Errors:
- OpenBao sealed, down or refusing our login: `ServiceUnavailableError` (503), so callers need no special case.
- A ciphertext that does not open (wrong context or altered): `DecryptError`.
"""
import base64
import logging
import threading
import time
from http import HTTPStatus
from pathlib import Path

import httpx

from app.core.errors import ServiceUnavailableError
from app.core.messages import Messages

log = logging.getLogger(__name__)

TOKEN_MARGIN_SECONDS = 60          # sign in again this long before the token would expire
DEFAULT_TIMEOUT_SECONDS = 5.0


class DecryptError(RuntimeError):
    """OpenBao refused to decrypt: the ciphertext or its context does not match."""


class OpenBaoClient:
    def __init__(self, addr: str, role_id: str, secret_id_file: Path, *,
                 timeout: float = DEFAULT_TIMEOUT_SECONDS, transport: httpx.BaseTransport | None = None):
        self._role_id = role_id
        self._secret_id_file = secret_id_file
        self._http = httpx.Client(base_url=addr.rstrip("/") + "/v1/", timeout=timeout, transport=transport)
        self._token: str | None = None
        self._token_expires = 0.0
        self._lock = threading.Lock()

    # ---------- Transit ----------

    def sign(self, key: str, data: bytes) -> bytes:
        body = self._post(f"transit/sign/{key}", {"input": _b64(data)})
        return _strip_prefix(body["signature"])

    def public_key(self, key: str) -> bytes:
        """The latest version's public key, raw bytes (Ed25519: 32 bytes)."""
        data = self._request("GET", f"transit/keys/{key}")
        return base64.b64decode(data["keys"][str(data["latest_version"])]["public_key"])

    def encrypt(self, key: str, plaintext: bytes, context: str) -> str:
        body = self._post(f"transit/encrypt/{key}", {"plaintext": _b64(plaintext), "context": _b64(context.encode())})
        return body["ciphertext"]

    def decrypt(self, key: str, ciphertext: str, context: str) -> bytes:
        try:
            body = self._post(f"transit/decrypt/{key}", {"ciphertext": ciphertext, "context": _b64(context.encode())})
        except _BadRequest as exc:
            raise DecryptError(str(exc)) from exc
        return base64.b64decode(body["plaintext"])

    # ---------- plumbing ----------

    def _post(self, path: str, body: dict) -> dict:
        return self._request("POST", path, body)

    def _request(self, method: str, path: str, body: dict | None = None) -> dict:
        response = self._send(method, path, body, self._current_token())
        if response.status_code == HTTPStatus.FORBIDDEN:        # token revoked or expired early: sign in once more
            response = self._send(method, path, body, self._current_token(force=True))
        if response.status_code == HTTPStatus.BAD_REQUEST:
            raise _BadRequest(_errors(response))
        if response.status_code != HTTPStatus.OK:
            log.error("OpenBao %s %s answered %s: %s", method, path, response.status_code, _errors(response))
            raise ServiceUnavailableError(Messages.KEY_STORE_UNAVAILABLE)
        return response.json()["data"]

    def _send(self, method: str, path: str, body: dict | None, token: str) -> httpx.Response:
        try:
            return self._http.request(method, path, json=body, headers={"X-Vault-Token": token})
        except httpx.HTTPError as exc:
            log.error("OpenBao not reachable: %s", exc)
            raise ServiceUnavailableError(Messages.KEY_STORE_UNAVAILABLE) from exc

    def _current_token(self, force: bool = False) -> str:
        with self._lock:
            if force or self._token is None or time.monotonic() >= self._token_expires:
                self._token, ttl = self._login()
                self._token_expires = time.monotonic() + max(ttl - TOKEN_MARGIN_SECONDS, 0)
            return self._token

    def _login(self) -> tuple[str, int]:
        try:
            secret_id = self._secret_id_file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            log.error("OpenBao secret_id file %s cannot be read: %s", self._secret_id_file, exc)
            raise ServiceUnavailableError(Messages.KEY_STORE_UNAVAILABLE) from exc
        try:
            response = self._http.post("auth/approle/login", json={"role_id": self._role_id, "secret_id": secret_id})
        except httpx.HTTPError as exc:
            log.error("OpenBao not reachable: %s", exc)
            raise ServiceUnavailableError(Messages.KEY_STORE_UNAVAILABLE) from exc
        if response.status_code != HTTPStatus.OK:
            log.error("OpenBao sign-in refused (%s): %s", response.status_code, _errors(response))
            raise ServiceUnavailableError(Messages.KEY_STORE_UNAVAILABLE)
        auth = response.json()["auth"]
        return auth["client_token"], int(auth["lease_duration"])


class _BadRequest(RuntimeError):
    pass


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _strip_prefix(value: str) -> bytes:
    """`vault:v1:<base64>` (OpenBao keeps Vault's prefix) to the raw bytes."""
    return base64.b64decode(value.rsplit(":", 1)[-1])


def _errors(response: httpx.Response) -> str:
    try:
        return "; ".join(response.json().get("errors", [])) or response.text[:200]
    except ValueError:
        return response.text[:200]
