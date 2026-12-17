"""Keys in OpenBao (ADR-008): same tokens and the same customer binding as the file keys, and a sealed or missing
OpenBao answers 503 instead of crashing."""
import os
from datetime import date, timedelta

import jwt
import pytest
from sqlalchemy import text

from app.config import load_settings
from app.core.errors import ServiceUnavailableError
from app.core.messages import Messages
from app.core.openbao import OpenBaoClient
from app.modules.feeds.vault import FileRootKey, OpenBaoRootKey, RootKeyError, wrap_context
from app.modules.licenses.signer import AUDIENCE, ISSUER, FileSigner, OpenBaoSigner
from tests.openbao_fake import FakeOpenBao

CLAIMS = {"sub": "c-1", "jti": "l-1", "iat": 1_700_000_000, "exp": 1_900_000_000, "customerName": "Acme Retail",
          "graceDays": 10, "seats": 50, "systems": ["plm", "erp"]}
CONTEXT = wrap_context("6f1c-acme")


@pytest.fixture
def bao() -> FakeOpenBao:
    return FakeOpenBao()


@pytest.fixture
def client_for(bao, tmp_path) -> OpenBaoClient:
    return bao.client(tmp_path / "secret_id")


# ---------- license signing ----------

def test_openbao_and_file_signers_make_the_same_token_for_the_same_key(bao, client_for):
    from_file = FileSigner(bao.signing_key)
    from_bao = OpenBaoSigner(client_for)
    assert from_bao.sign(CLAIMS) == from_file.sign(CLAIMS)
    assert from_bao.fingerprint == from_file.fingerprint
    assert from_bao.public_key_pem == from_file.public_key_pem


def test_the_file_signer_still_writes_what_pyjwt_wrote(bao):
    expected = jwt.encode({**CLAIMS, "iss": ISSUER, "aud": AUDIENCE}, bao.signing_key, algorithm="EdDSA")
    assert FileSigner(bao.signing_key).sign(CLAIMS) == expected


def test_a_token_signed_in_openbao_verifies_with_the_published_key(client_for):
    signer = OpenBaoSigner(client_for)
    claims = jwt.decode(signer.sign(CLAIMS), signer.public_key_pem, algorithms=["EdDSA"], issuer=ISSUER,
                        audience=AUDIENCE, options={"verify_exp": False})
    assert claims["customerName"] == "Acme Retail" and claims["systems"] == ["plm", "erp"]


def test_a_sealed_openbao_answers_503_and_the_public_key_is_read_once_it_opens(bao, client_for):
    signer = OpenBaoSigner(client_for)
    bao.sealed = True
    with pytest.raises(ServiceUnavailableError, match="unseal"):
        signer.sign(CLAIMS)
    with pytest.raises(ServiceUnavailableError):
        _ = signer.public_key_pem
    bao.sealed = False
    assert signer.public_key_pem.startswith("-----BEGIN PUBLIC KEY-----")


# ---------- feed root key ----------

def test_a_wrapped_key_opens_only_for_its_own_customer(client_for):
    root = OpenBaoRootKey(client_for)
    secret = os.urandom(32)
    wrapped = root.wrap(secret, CONTEXT)
    assert wrapped.startswith("vault:v1:") and root.unwrap(wrapped, CONTEXT) == secret
    with pytest.raises(RootKeyError):
        root.unwrap(wrapped, wrap_context("another-customer"))
    assert len(root.key_id) <= 16


def test_a_key_still_wrapped_by_the_file_root_key_says_to_move_it(client_for):
    old = FileRootKey(os.urandom(32)).wrap(os.urandom(32), CONTEXT)
    with pytest.raises(RootKeyError, match="move_keys_to_openbao"):
        OpenBaoRootKey(client_for).unwrap(old, CONTEXT)


# ---------- sign-in to OpenBao ----------

def test_an_expired_token_signs_in_again_once(bao, client_for):
    root = OpenBaoRootKey(client_for)
    root.wrap(b"x", CONTEXT)
    bao.expire_tokens()
    root.wrap(b"x", CONTEXT)
    assert bao.logins == 2


def test_a_wrong_secret_id_is_503_not_a_crash(bao, tmp_path):
    client = bao.client(tmp_path / "secret_id")
    (tmp_path / "secret_id").write_text("not-the-secret")
    with pytest.raises(ServiceUnavailableError):
        OpenBaoRootKey(client).wrap(b"x", CONTEXT)


def test_a_missing_secret_id_file_is_503(bao, tmp_path):
    client = bao.client(tmp_path / "secret_id")
    (tmp_path / "secret_id").unlink()
    with pytest.raises(ServiceUnavailableError):
        OpenBaoSigner(client).sign(CLAIMS)


def test_unreachable_openbao_is_503(tmp_path):
    (tmp_path / "secret_id").write_text("s")
    client = OpenBaoClient("http://127.0.0.1:1", "r", tmp_path / "secret_id", timeout=0.5)
    with pytest.raises(ServiceUnavailableError):
        OpenBaoSigner(client).sign(CLAIMS)


# ---------- settings ----------

BASE_ENV = {"DATABASE_URL": "postgresql+psycopg://u:p@h/db_test", "JWT_SECRET": "x" * 40,
            "TOTP_ENCRYPTION_KEY": "k"}


def _env(monkeypatch, **values):
    for name in ("KEY_BACKEND", "OPENBAO_ADDR", "OPENBAO_ROLE_ID", "OPENBAO_SECRET_ID_FILE"):
        monkeypatch.delenv(name, raising=False)
    for name, value in {**BASE_ENV, **values}.items():
        monkeypatch.setenv(name, value)


def test_file_is_the_default_backend(monkeypatch):
    _env(monkeypatch)
    assert load_settings().key_backend == "file"


def test_an_unknown_backend_stops_the_start(monkeypatch):
    _env(monkeypatch, KEY_BACKEND="kms")
    with pytest.raises(RuntimeError, match="KEY_BACKEND"):
        load_settings()


@pytest.mark.parametrize("missing", ["OPENBAO_ADDR", "OPENBAO_ROLE_ID", "OPENBAO_SECRET_ID_FILE"])
def test_openbao_needs_its_address_role_and_secret_file(monkeypatch, tmp_path, missing):
    secret = tmp_path / "secret_id"
    secret.write_text("s")
    values = {"KEY_BACKEND": "openbao", "OPENBAO_ADDR": "http://openbao:8200", "OPENBAO_ROLE_ID": "r",
              "OPENBAO_SECRET_ID_FILE": str(secret)}
    values.pop(missing)
    _env(monkeypatch, **values)
    with pytest.raises(RuntimeError, match="OPENBAO"):
        load_settings()


# ---------- through the API ----------

@pytest.fixture
def on_openbao(app, bao, client_for):
    app.state.license_signer, app.state.feed_root_key = OpenBaoSigner(client_for), OpenBaoRootKey(client_for)
    return bao


@pytest.fixture
def customer(client, auth):
    return client.post("/api/v1/customers", headers=auth, json={"name": "Acme Retail", "industry": "Apparel"}
                       ).json()["data"]


def _issue(client, auth, customer_id):
    body = {"validUntil": (date.today() + timedelta(days=365)).isoformat(), "seats": 50, "systems": ["plm"]}
    return client.post(f"/api/v1/customers/{customer_id}/licenses", headers=auth, json=body)


def test_a_license_issued_through_openbao_verifies_and_the_customer_key_is_wrapped_there(
        client, auth, customer, on_openbao, owner_engine):
    response = _issue(client, auth, customer["id"])
    assert response.status_code == 201, response.text
    key = client.get("/api/v1/licenses/signing-key", headers=auth).json()["data"]
    claims = jwt.decode(response.json()["data"]["token"], key["publicKeyPem"], algorithms=["EdDSA"], issuer=ISSUER,
                        audience=AUDIENCE, options={"verify_exp": False})
    assert claims["sub"] == customer["customerId"]
    with owner_engine.connect() as connection:
        connection.execute(text("SELECT set_config('app.customer_id', :c, false)"), {"c": str(customer["id"])})
        wrapped, root_id = connection.execute(text("SELECT wrapped_private_key, root_key_id FROM customer_key")).one()
    assert wrapped.startswith("vault:v1:") and root_id == "bao:feed-root"


def test_a_sealed_openbao_gives_503_on_issue_and_signing_key_and_the_rest_works(client, auth, customer, on_openbao):
    on_openbao.sealed = True
    response = _issue(client, auth, customer["id"])
    assert response.status_code == 503 and response.json()["message"] == Messages.KEY_STORE_UNAVAILABLE
    assert client.get("/api/v1/licenses/signing-key", headers=auth).status_code == 503
    assert client.get("/api/v1/customers", headers=auth).status_code == 200
