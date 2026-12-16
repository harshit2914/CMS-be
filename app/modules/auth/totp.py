"""Authenticator codes (TOTP, RFC 6238: 6 digits, 30-second steps, SHA-1, as every authenticator app expects).

The secret is stored only encrypted (Fernet, TOTP_ENCRYPTION_KEY), so a copy of the database alone cannot make
codes. A code is accepted for the current step or one step either side (clock drift), and never for a step at or
before the last one accepted, so an overheard code cannot be used again.
"""
import hmac
from datetime import datetime

import pyotp
from cryptography.fernet import Fernet, InvalidToken

DIGITS = 6
STEP_SECONDS = 30
DRIFT_STEPS = 1


class TotpKeyError(RuntimeError):
    """The stored secret cannot be decrypted: TOTP_ENCRYPTION_KEY changed or the value was tampered with."""


class SecretBox:
    def __init__(self, key: str):
        try:
            self._fernet = Fernet(key.encode())
        except (ValueError, TypeError) as exc:
            raise RuntimeError("TOTP_ENCRYPTION_KEY is not a valid Fernet key.") from exc

    def seal(self, secret: str) -> str:
        return self._fernet.encrypt(secret.encode()).decode()

    def open(self, sealed: str) -> str:
        try:
            return self._fernet.decrypt(sealed.encode()).decode()
        except InvalidToken as exc:
            raise TotpKeyError("A stored authenticator secret cannot be decrypted.") from exc


def new_secret() -> str:
    return pyotp.random_base32()            # 160 random bits


def provisioning_uri(secret: str, email: str, issuer: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)


def matching_step(secret: str, code: str, now: datetime, last_step: int | None) -> int | None:
    """The step this code belongs to, or None when it is wrong, malformed or already used."""
    if len(code) != DIGITS or not code.isdigit():
        return None
    totp = pyotp.TOTP(secret)
    current = totp.timecode(now)
    for step in range(current - DRIFT_STEPS, current + DRIFT_STEPS + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(totp.generate_otp(step), code):
            return step
    return None
