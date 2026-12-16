"""Rules for a new or reset password (ADR-003, same rules as ADPI): 12 to 128 characters, not the email, and not a common password.

The common-password list ships with the code (common_passwords.txt), so the check needs no network."""
from functools import lru_cache
from pathlib import Path

from app.core.errors import BadRequestError
from app.core.messages import Messages

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128
_COMMON_PASSWORDS_FILE = Path(__file__).with_name("common_passwords.txt")
_HEADER_PREFIX = "# "


@lru_cache(maxsize=1)
def _common_passwords() -> frozenset[str]:
    lines = _COMMON_PASSWORDS_FILE.read_text(encoding="utf-8").splitlines()
    return frozenset(line for line in lines if line and not line.startswith(_HEADER_PREFIX))


def password_problem(password: str, email: str) -> str | None:
    """Why this password may not be used, or None when it may."""
    if len(password) < MIN_PASSWORD_LENGTH:
        return Messages.PASSWORD_TOO_SHORT.format(minimum=MIN_PASSWORD_LENGTH)
    if len(password) > MAX_PASSWORD_LENGTH:
        return Messages.PASSWORD_TOO_LONG.format(maximum=MAX_PASSWORD_LENGTH)
    lowered = password.strip().lower()
    address = email.strip().lower()
    if lowered in {address, address.split("@")[0]}:
        return Messages.PASSWORD_IS_EMAIL
    if lowered in _common_passwords():
        return Messages.PASSWORD_TOO_COMMON
    return None


def check_password(password: str, email: str) -> None:
    """Raise 400 with the reason when the password breaks a rule."""
    problem = password_problem(password, email)
    if problem:
        raise BadRequestError(problem)
