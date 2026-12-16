"""Test setup. The suite runs against a real PostgreSQL (row-level security cannot be tested on anything else):

- TEST_MIGRATION_DATABASE_URL: the schema owner, used to migrate and to empty tables between tests.
- TEST_DATABASE_URL: the app's restricted role (cms_app), used by the app under test.

Both come from the environment or .env (docker compose's database has a `cms_test` database for this). The suite
refuses a database whose name does not end in `_test`, since it drops every table.
"""
import os
from collections.abc import Iterator
from dataclasses import dataclass

import pyotp
import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dotenv import load_dotenv
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, make_url, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from alembic import command
from alembic.config import Config
from app.config import Settings
from app.core.enums import SystemRole
from app.core.rate_limit import limiter
from app.database.base import Base
from app.main import create_app
from app.modules.auth.service import hash_password
from app.modules.auth.totp import SecretBox
from app.modules.roles import repository as roles_repo

load_dotenv()

APP_URL = os.getenv("TEST_DATABASE_URL")
OWNER_URL = os.getenv("TEST_MIGRATION_DATABASE_URL")
ORIGIN = "http://testserver"
CSRF = {"X-Requested-With": "vividnexus-cms", "Origin": ORIGIN}
PASSWORD = "correct horse battery staple"
TOTP_KEY = Fernet.generate_key().decode()


def _alembic(connection) -> Config:
    from pathlib import Path
    config = Config()
    config.set_main_option("script_location",
                           str(Path(__file__).resolve().parent.parent / "app" / "database" / "migrations"))
    config.attributes["connection"] = connection
    return config


@pytest.fixture(scope="session")
def owner_engine() -> Iterator[Engine]:
    if not APP_URL or not OWNER_URL:
        pytest.exit("Set TEST_DATABASE_URL and TEST_MIGRATION_DATABASE_URL (see README, Tests).", returncode=2)
    for url in (APP_URL, OWNER_URL):
        if not (make_url(url).database or "").endswith("_test"):
            pytest.exit("The test database name must end in _test: the suite drops every table.", returncode=2)
    engine = create_engine(OWNER_URL)
    with engine.connect() as connection:
        config = _alembic(connection)
        command.downgrade(config, "base")
        command.upgrade(config, "head")
        connection.commit()
    yield engine
    engine.dispose()


@pytest.fixture(autouse=True)
def empty_tables(owner_engine: Engine) -> None:
    tables = ", ".join(table.name for table in Base.metadata.sorted_tables)
    with owner_engine.begin() as connection:
        connection.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))  # noqa: S608 (names from models)
    limiter.reset()


@pytest.fixture(scope="session")
def signing_key_path(tmp_path_factory) -> str:
    path = tmp_path_factory.mktemp("keys") / "license_signing_key.pem"
    path.write_bytes(Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return path


@pytest.fixture(scope="session")
def root_key_path(tmp_path_factory) -> str:
    import base64
    path = tmp_path_factory.mktemp("root") / "feed_root_key"
    path.write_text(base64.b64encode(os.urandom(32)).decode())
    return path


@pytest.fixture
def settings(signing_key_path, root_key_path) -> Settings:
    return Settings(database_url=APP_URL, jwt_secret="test-secret-0123456789-0123456789-0123456789",
                    totp_encryption_key=TOTP_KEY, license_signing_key_path=signing_key_path,
                    feed_root_key_path=root_key_path,
                    auth_cookie_secure=False, allowed_origins=(ORIGIN,), rate_limit_enabled=False)


@pytest.fixture
def app(settings):
    return create_app(settings, seed=False)


@pytest.fixture
def client(app) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


@dataclass
class Staff:
    id: int
    email: str
    secret: str | None


def role_id(engine: Engine, key: str = SystemRole.SUPER_ADMIN) -> int:
    """A system role's id, seeding the system roles first (tables are emptied between tests)."""
    with Session(engine) as session, session.begin():
        roles_repo.ensure_system_roles(session)
        return roles_repo.get_role_by_key(session, key).id


def new_staff(engine: Engine, email: str, name: str = "Ana", role: str = SystemRole.SUPPORT) -> dict:
    """Body for POST /staff, confirmed with the signed-in admin's password."""
    return {"email": email, "name": name, "roleId": role_id(engine, role), "currentPassword": PASSWORD}


def add_staff(engine: Engine, email: str, *, totp: bool = True, must_change: bool = False,
              active: bool = True, role: str | int = SystemRole.SUPER_ADMIN) -> Staff:
    """A staff row written as the owner, with 2FA already set up unless totp=False. `role` is a SystemRole key or a
    role id."""
    secret = pyotp.random_base32() if totp else None
    role = role if isinstance(role, int) else role_id(engine, role)
    with engine.begin() as connection:
        user_id = connection.execute(text(
            "INSERT INTO staff_user (email, name, password_hash, role_id, is_active, must_change_password, "
            "totp_secret_encrypted, totp_enabled_at, created_at, updated_at) VALUES (:email, :name, :hash, :role, "
            ":active, :must, CAST(:secret AS text), CASE WHEN CAST(:secret AS text) IS NULL THEN NULL ELSE now() END, now(), now()) "
            "RETURNING id"),
            {"email": email, "name": email.split("@")[0].title(), "hash": hash_password(PASSWORD),
             "role": role, "active": active, "must": must_change,
             "secret": SecretBox(TOTP_KEY).seal(secret) if secret else None}).scalar_one()
    return Staff(user_id, email, secret)


def allow_code_again(engine: Engine, staff: Staff) -> None:
    """Codes cannot be reused; tests that sign in twice within 30 seconds forget the last accepted step."""
    with engine.begin() as connection:
        connection.execute(text("UPDATE staff_user SET totp_last_step = NULL WHERE id = :id"), {"id": staff.id})


def sign_in(client: TestClient, engine: Engine, staff: Staff) -> str:
    """Both steps; returns the access token."""
    allow_code_again(engine, staff)
    step1 = client.post("/api/v1/auth/login", json={"email": staff.email, "password": PASSWORD})
    assert step1.status_code == 200, step1.text
    challenge = step1.json()["data"]["challenge"]
    step2 = client.post("/api/v1/auth/totp", json={"challenge": challenge, "code": pyotp.TOTP(staff.secret).now()})
    assert step2.status_code == 200, step2.text
    return step2.json()["data"]["accessToken"]


@pytest.fixture
def admin(owner_engine) -> Staff:
    return add_staff(owner_engine, "brion@vividnexus.example")


@pytest.fixture
def auth(client, owner_engine, admin) -> dict:
    return {"Authorization": f"Bearer {sign_in(client, owner_engine, admin)}"}
