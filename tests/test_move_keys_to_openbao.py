"""Moving the keys into OpenBao (ADR-008, app/tools/move_keys_to_openbao.py): re-wrapping is all or nothing, a dry
run changes nothing, and a second run skips what already moved."""
import base64
from datetime import date, timedelta

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap_with_padding
from sqlalchemy import text

from app.database.connection import make_engine, make_session_factory
from app.modules.feeds.vault import FileRootKey, OpenBaoRootKey, RootKeyError, wrap_context
from app.tools.move_keys_to_openbao import rewrap, wrap_for_import
from tests.conftest import APP_URL
from tests.openbao_fake import FakeOpenBao


@pytest.fixture
def factory():
    engine = make_engine(APP_URL)
    yield make_session_factory(engine)
    engine.dispose()


@pytest.fixture
def file_root(root_key_path) -> FileRootKey:
    return FileRootKey.from_file(root_key_path)


@pytest.fixture
def bao_root(tmp_path) -> OpenBaoRootKey:
    return OpenBaoRootKey(FakeOpenBao().client(tmp_path / "secret_id"))


@pytest.fixture
def licensed_customers(client, auth) -> list[dict]:
    """Two customers whose feed keys the API made with the file root key (issuing a license makes one)."""
    customers = []
    for name in ("Acme Retail", "Brio Home"):
        customer = client.post("/api/v1/customers", headers=auth, json={"name": name, "industry": "Apparel"}
                               ).json()["data"]
        body = {"validUntil": (date.today() + timedelta(days=365)).isoformat(), "seats": 5, "systems": ["plm"]}
        assert client.post(f"/api/v1/customers/{customer['id']}/licenses", headers=auth, json=body).status_code == 201
        customers.append(customer)
    client.post("/api/v1/customers", headers=auth, json={"name": "No License Yet", "industry": "Apparel"})
    return customers


def _key_row(owner_engine, customer_id: int) -> tuple[str, str]:
    with owner_engine.connect() as connection:       # the owner is not held by row-level security: filter by hand
        return tuple(connection.execute(text("SELECT wrapped_private_key, root_key_id FROM customer_key "
                                             "WHERE customer_id = :c"), {"c": customer_id}).one())


def test_a_dry_run_counts_and_changes_nothing(factory, file_root, bao_root, licensed_customers, owner_engine):
    before = _key_row(owner_engine, licensed_customers[0]["id"])
    counts = rewrap(factory, file_root, bao_root, apply=False)
    assert counts == {"customers": 3, "moved": 2, "alreadyMoved": 0, "noKey": 1}
    assert _key_row(owner_engine, licensed_customers[0]["id"]) == before


def test_apply_moves_every_key_and_each_still_opens_for_its_customer(factory, file_root, bao_root,
                                                                    licensed_customers, owner_engine):
    originals = {}
    for customer in licensed_customers:
        wrapped, _ = _key_row(owner_engine, customer["id"])
        originals[customer["id"]] = file_root.unwrap(wrapped, wrap_context(customer["customerId"]))
    assert rewrap(factory, file_root, bao_root, apply=True)["moved"] == 2
    for customer in licensed_customers:
        wrapped, root_id = _key_row(owner_engine, customer["id"])
        assert root_id == bao_root.key_id and wrapped.startswith("vault:v1:")
        assert bao_root.unwrap(wrapped, wrap_context(customer["customerId"])) == originals[customer["id"]]
    assert rewrap(factory, file_root, bao_root, apply=True) == {"customers": 3, "moved": 0, "alreadyMoved": 2,
                                                                "noKey": 1}


def test_a_wrong_root_key_file_moves_nothing(factory, bao_root, licensed_customers, owner_engine):
    before = _key_row(owner_engine, licensed_customers[0]["id"])
    with pytest.raises(RootKeyError):
        rewrap(factory, FileRootKey(b"\x00" * 32), bao_root, apply=True)
    assert _key_row(owner_engine, licensed_customers[0]["id"]) == before


def test_the_import_format_is_rsa_oaep_then_aes_key_wrap_of_pkcs8():
    wrapping = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    wrapping_pem = wrapping.public_key().public_bytes(serialization.Encoding.PEM,
                                                      serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    key = Ed25519PrivateKey.generate()
    blob = base64.b64decode(wrap_for_import(wrapping_pem, key))
    ephemeral = wrapping.decrypt(blob[:256], padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                                          algorithm=hashes.SHA256(), label=None))
    pkcs8 = aes_key_unwrap_with_padding(ephemeral, blob[256:])
    assert pkcs8 == key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption())
