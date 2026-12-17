"""Application settings, read from environment variables (never hard-coded)."""
import os
from dataclasses import dataclass
from pathlib import Path

MIN_JWT_SECRET_BYTES = 32                   # HS256 needs a key at least as long as its output
DEFAULT_ALLOWED_ORIGINS = ("http://localhost:3100", "http://127.0.0.1:3100")
KEY_BACKEND_FILE = "file"
KEY_BACKEND_OPENBAO = "openbao"
KEY_BACKENDS = (KEY_BACKEND_FILE, KEY_BACKEND_OPENBAO)


@dataclass(frozen=True)
class Settings:
    # The app connects as the restricted role (cms_app): not the owner, no BYPASSRLS, so row-level security applies
    # to every query it makes (ADR-001). Migrations run apart, as the owner (MIGRATION_DATABASE_URL).
    database_url: str
    jwt_secret: str
    # Fernet key that encrypts each staff member's 2FA secret at rest (ADR-003).
    totp_encryption_key: str
    # Ed25519 private key that signs licenses (ADR-004). Missing: issuing answers 503, everything else works.
    license_signing_key_path: Path | None = None
    # Root key that wraps every customer's feed key (ADR-005): 32 random bytes, base64, in a file. Part 6 moves it into
    # OpenBao. Missing: issuing a license and opening feeds answer 503; receiving still works (stored unopened).
    feed_root_key_path: Path | None = None
    # Where the two keys above live (ADR-008): `file` (the paths above) or `openbao` (Transit keys; the paths are
    # then not used). `openbao` needs the address, the API's AppRole role_id and a file holding its secret_id.
    key_backend: str = "file"
    openbao_addr: str | None = None
    openbao_role_id: str | None = None
    openbao_secret_id_file: Path | None = None
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 15
    auth_session_days: int = 1                     # staff sign in again every day
    auth_cookie_secure: bool = True                # false only for local http://localhost
    refresh_grace_seconds: int = 10
    sign_in_challenge_seconds: int = 300           # time between the password and the authenticator code
    allowed_origins: tuple[str, ...] = DEFAULT_ALLOWED_ORIGINS
    api_docs_enabled: bool = False
    rate_limit_enabled: bool = True
    admin_email: str | None = None                 # first Super Admin, created at start if no staff has this email
    admin_password: str | None = None
    admin_name: str = "Super Admin"
    totp_issuer: str = "VividNexus CMS"
    # License check-in (ADR-006): how long a lease lets ADPI run without a fresh one, and when ADPI is asked to come
    # back. `leaseDays` in every license that requires check-in comes from lease_days.
    lease_days: int = 7
    check_in_minutes: int = 60


def load_settings() -> Settings:
    secret = _required("JWT_SECRET")
    if len(secret.encode()) < MIN_JWT_SECRET_BYTES:
        raise RuntimeError(f"JWT_SECRET must be at least {MIN_JWT_SECRET_BYTES} bytes.")
    key_file = os.getenv("LICENSE_SIGNING_KEY_FILE")
    root_file = os.getenv("FEED_ROOT_KEY_FILE")
    key_backend = os.getenv("KEY_BACKEND", KEY_BACKEND_FILE).strip().lower()
    if key_backend not in KEY_BACKENDS:
        raise RuntimeError(f"KEY_BACKEND must be one of: {', '.join(KEY_BACKENDS)}.")
    secret_id_file = os.getenv("OPENBAO_SECRET_ID_FILE")
    if key_backend == KEY_BACKEND_OPENBAO:
        _required("OPENBAO_ADDR")
        _required("OPENBAO_ROLE_ID")
        if not secret_id_file or not Path(secret_id_file).is_file():
            raise RuntimeError("OPENBAO_SECRET_ID_FILE must point to the file holding the API's secret_id.")
    return Settings(
        database_url=_required("DATABASE_URL"),
        jwt_secret=secret,
        totp_encryption_key=_required("TOTP_ENCRYPTION_KEY"),
        license_signing_key_path=Path(key_file) if key_file else None,
        feed_root_key_path=Path(root_file) if root_file else None,
        key_backend=key_backend,
        openbao_addr=os.getenv("OPENBAO_ADDR") or None,
        openbao_role_id=os.getenv("OPENBAO_ROLE_ID") or None,
        openbao_secret_id_file=Path(secret_id_file) if secret_id_file else None,
        access_token_minutes=_positive_int("ACCESS_TOKEN_MINUTES", 15),
        auth_session_days=_positive_int("AUTH_SESSION_DAYS", 1),
        auth_cookie_secure=_flag("AUTH_COOKIE_SECURE", True),
        allowed_origins=_list("CORS_ORIGINS") or DEFAULT_ALLOWED_ORIGINS,
        api_docs_enabled=_flag("API_DOCS_ENABLED", False),
        rate_limit_enabled=_flag("RATE_LIMIT_ENABLED", True),
        admin_email=os.getenv("ADMIN_EMAIL") or None,
        admin_password=os.getenv("ADMIN_PASSWORD") or None,
        admin_name=os.getenv("ADMIN_NAME") or "Super Admin",
        lease_days=_int_between("LEASE_DAYS", 7, 1, 30),
        check_in_minutes=_int_between("CHECK_IN_MINUTES", 60, 5, 1440),
    )


def _required(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"{name} is not set. Copy .env.example to .env and set it.")
    return value


def _positive_int(name: str, default: int) -> int:
    value = int(os.getenv(name, str(default)))
    if value < 1:
        raise RuntimeError(f"{name} must be 1 or more.")
    return value


def _int_between(name: str, default: int, low: int, high: int) -> int:
    """A bounded whole number. Outside the bounds the API refuses to start: ADPI refuses a license whose leaseDays
    lies outside 1..30, so a wrong value here must never reach a signed token."""
    raw = os.getenv(name, str(default))
    try:
        value = int(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be a whole number from {low} to {high}.") from exc
    if not low <= value <= high:
        raise RuntimeError(f"{name} must be from {low} to {high}.")
    return value


def _flag(name: str, default: bool) -> bool:
    value = os.getenv(name)
    return default if value is None else value.strip().lower() in {"1", "true", "yes", "on"}


def _list(name: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in os.getenv(name, "").split(",") if part.strip())
