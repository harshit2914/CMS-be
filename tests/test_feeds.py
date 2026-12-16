"""Feeds from ADPI (ADR-005): enrollment by one-time code, signed and encrypted envelopes, opening with a reason."""
import base64
import json
from datetime import date, datetime, timedelta, timezone

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import create_engine, text

from app.modules.feeds import envelope as env
from tests.conftest import APP_URL

USAGE = {"connectedSystems": 4, "insightsGenerated": 12, "insightsAdopted": 3}
PAYLOAD = {"customerName": "Retail sample", "systems": [{"name": "PLM", "columns": 55, "rows": 10000}]}


@pytest.fixture
def licensed(client, auth):
    """A customer with a license; returns (customer, the license's claims)."""
    customer = client.post("/api/v1/customers", headers=auth, json={"name": "Retail Sample Co"}).json()["data"]
    token = client.post(f"/api/v1/customers/{customer['id']}/licenses", headers=auth, json={
        "validUntil": (date.today() + timedelta(days=365)).isoformat(), "seats": 50,
        "systems": ["plm", "erp", "pim", "scm"]}).json()["data"]["token"]
    return customer, jwt.decode(token, options={"verify_signature": False})


def _code(client, auth, customer_id):
    response = client.post(f"/api/v1/customers/{customer_id}/enrollment-code", headers=auth)
    assert response.status_code == 201
    return response.json()["data"]["code"]


def _enroll(client, customer_public_id, code, key=None):
    key = key or Ed25519PrivateKey.generate()
    public_b64 = env.b64e(env.raw_public(key.public_key()))
    proof = env.b64e(key.sign(env.enroll_message(customer_public_id, public_b64)))
    response = client.post("/api/v1/agent/enroll", json={"customerId": customer_public_id, "code": code,
                                                         "installPublicKey": public_b64, "proof": proof,
                                                         "adpiVersion": "0.3.0"})
    return response, key


@pytest.fixture
def enrolled(client, auth, licensed):
    customer, claims = licensed
    response, key = _enroll(client, claims["sub"], _code(client, auth, customer["id"]))
    assert response.status_code == 200, response.text
    return customer, claims, response.json()["data"]["installId"], key


def _feed_key(claims) -> bytes:
    padded = claims["feedKey"] + "=" * (-len(claims["feedKey"]) % 4)
    return base64.urlsafe_b64decode(padded)


def _seal(claims, install_id, key, kind="silo_metadata", payload=PAYLOAD, **extra):
    return env.seal(payload, customer_id=claims["sub"], install_id=install_id, kind=kind, schema_version=1,
                    usage=USAGE, customer_public_raw=_feed_key(claims), install_key=key, **extra)


def test_a_license_carries_the_customers_feed_key(licensed):
    _, claims = licensed
    assert len(_feed_key(claims)) == 32


def test_enrollment_links_the_install_and_shows_on_the_customer(client, auth, enrolled):
    customer, _, install_id, _ = enrolled
    shown = client.get(f"/api/v1/customers/{customer['id']}", headers=auth).json()["data"]
    assert shown["install"]["installId"] == install_id and shown["install"]["adpiVersion"] == "0.3.0"
    installs = client.get(f"/api/v1/customers/{customer['id']}/installs", headers=auth).json()["data"]
    assert [i["isActive"] for i in installs] == [True]


def test_an_enrollment_code_works_once(client, auth, licensed):
    customer, claims = licensed
    code = _code(client, auth, customer["id"])
    assert _enroll(client, claims["sub"], code)[0].status_code == 200
    again = _enroll(client, claims["sub"], code)[0]
    assert again.status_code == 400 and "wrong or expired" in again.json()["message"]


def test_a_new_code_cancels_the_unused_one(client, auth, licensed):
    customer, claims = licensed
    first = _code(client, auth, customer["id"])
    _code(client, auth, customer["id"])
    assert _enroll(client, claims["sub"], first)[0].status_code == 400


def test_an_expired_code_is_refused(client, auth, licensed, owner_engine):
    customer, claims = licensed
    code = _code(client, auth, customer["id"])
    with owner_engine.begin() as connection:
        connection.execute(text("SELECT set_config('app.customer_id', :c, true)"), {"c": str(customer["id"])})
        connection.execute(text("UPDATE enrollment_code SET expires_at = now() - interval '1 minute'"))
    assert _enroll(client, claims["sub"], code)[0].status_code == 400


def test_a_code_for_one_customer_does_not_link_another(client, auth, licensed):
    customer, _ = licensed
    other = client.post("/api/v1/customers", headers=auth, json={"name": "Other Co"}).json()["data"]
    code = _code(client, auth, customer["id"])
    assert _enroll(client, other["customerId"], code)[0].status_code == 400


def test_enrollment_needs_proof_of_the_install_key(client, auth, licensed):
    customer, claims = licensed
    key, imposter = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    public_b64 = env.b64e(env.raw_public(key.public_key()))
    proof = env.b64e(imposter.sign(env.enroll_message(claims["sub"], public_b64)))
    response = client.post("/api/v1/agent/enroll", json={
        "customerId": claims["sub"], "code": _code(client, auth, customer["id"]), "installPublicKey": public_b64,
        "proof": proof})
    assert response.status_code == 400


def test_a_feed_is_stored_unopened_and_its_usage_reaches_the_customer(client, auth, enrolled, owner_engine):
    customer, claims, install_id, key = enrolled
    response = client.post("/api/v1/agent/feeds", json=_seal(claims, install_id, key))
    assert response.status_code == 200, response.text
    assert response.json()["data"]["nextDueAt"]
    shown = client.get(f"/api/v1/customers/{customer['id']}", headers=auth).json()["data"]
    assert shown["feeds"]["usage"] == USAGE
    with owner_engine.connect() as connection:
        connection.execute(text("SELECT set_config('app.customer_id', :c, false)"), {"c": str(customer["id"])})
        stored = connection.execute(text("SELECT ciphertext FROM feed")).scalar_one()
    assert b"Retail sample" not in stored                       # stored encrypted


def test_the_same_feed_twice_is_409(client, enrolled):
    _, claims, install_id, key = enrolled
    sealed = _seal(claims, install_id, key)
    assert client.post("/api/v1/agent/feeds", json=sealed).status_code == 200
    assert client.post("/api/v1/agent/feeds", json=sealed).status_code == 409


def test_a_changed_header_or_ciphertext_is_refused(client, enrolled):
    _, claims, install_id, key = enrolled
    sealed = _seal(claims, install_id, key)
    tampered = json.loads(json.dumps(sealed))
    tampered["header"]["usage"]["connectedSystems"] = 1           # cheaper bill
    assert client.post("/api/v1/agent/feeds", json=tampered).status_code == 401
    swapped = json.loads(json.dumps(sealed))
    swapped["ciphertext"] = env.b64e(b"x" * sealed["header"]["ciphertextBytes"])
    assert client.post("/api/v1/agent/feeds", json=swapped).status_code == 401


def test_a_feed_signed_by_another_key_is_refused(client, enrolled):
    _, claims, install_id, _ = enrolled
    assert client.post("/api/v1/agent/feeds",
                       json=_seal(claims, install_id, Ed25519PrivateKey.generate())).status_code == 401


def test_a_revoked_install_is_refused(client, auth, enrolled):
    customer, claims, install_id, key = enrolled
    client.post(f"/api/v1/customers/{customer['id']}/installs/{install_id}/revoke", headers=auth)
    response = client.post("/api/v1/agent/feeds", json=_seal(claims, install_id, key))
    assert response.status_code == 401 and "Link this ADPI again" in response.json()["message"]


def test_enrolling_again_replaces_the_old_install(client, auth, enrolled):
    customer, claims, old_install, old_key = enrolled
    response, _ = _enroll(client, claims["sub"], _code(client, auth, customer["id"]))
    assert response.status_code == 200
    assert client.post("/api/v1/agent/feeds", json=_seal(claims, old_install, old_key)).status_code == 401


@pytest.mark.parametrize("change, status", [({"kind": "everything"}, 422),
                                            ({"created_at": "2020-01-01T00:00:00Z"}, 422)])
def test_unknown_kinds_and_stale_feeds_are_refused(client, enrolled, change, status):
    _, claims, install_id, key = enrolled
    kind = change.get("kind", "silo_metadata")
    sealed = _seal(claims, install_id, key, kind=kind, created_at=change.get("created_at"))
    assert client.post("/api/v1/agent/feeds", json=sealed).status_code == status


def test_a_header_value_of_the_wrong_type_is_refused_not_coerced(client, enrolled):
    _, claims, install_id, key = enrolled
    sealed = _seal(claims, install_id, key)
    sealed["header"]["schemaVersion"] = "1"                 # a string, not the number the signature covers
    assert client.post("/api/v1/agent/feeds", json=sealed).status_code == 422


def test_broken_compressed_content_is_an_envelope_error_not_a_crash():
    import gzip
    import hashlib

    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    customer = X25519PrivateKey.generate()
    sealed = env.seal(PAYLOAD, customer_id="c", install_id="i", kind="silo_metadata", schema_version=1, usage=USAGE,
                      customer_public_raw=env.raw_public(customer.public_key()), install_key=Ed25519PrivateKey.generate())
    header = sealed["header"]
    # Re-encrypt a truncated gzip stream under the same data key, so the tag is valid but inflating fails.
    data_key = AESGCM(env._kek(customer.exchange(env.X25519PublicKey.from_public_bytes(
        env.b64d(header["encryption"]["ephemeralPublicKey"], "e"))), env.b64d(header["encryption"]["ephemeralPublicKey"],
        "e"), env.raw_public(customer.public_key()))).decrypt(env.b64d(header["encryption"]["wrapNonce"], "n"),
        env.b64d(header["encryption"]["wrappedKey"], "k"), env.aad(header["feedId"], "c", "silo_metadata", 1))
    broken = AESGCM(data_key).encrypt(env.b64d(header["encryption"]["dataNonce"], "d"),
                                      gzip.compress(b'{"a": 1}')[:-6], env.aad(header["feedId"], "c", "silo_metadata", 1))
    header["ciphertextSha256"], header["ciphertextBytes"] = hashlib.sha256(broken).hexdigest(), len(broken)
    with pytest.raises(env.EnvelopeError, match="compressed content is broken"):
        env.open_payload(header, broken, customer)


def test_a_feed_locked_with_another_key_is_refused(client, enrolled):
    _, claims, install_id, key = enrolled
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    wrong = env.raw_public(X25519PrivateKey.generate().public_key())
    sealed = env.seal(PAYLOAD, customer_id=claims["sub"], install_id=install_id, kind="silo_metadata",
                      schema_version=1, usage=USAGE, customer_public_raw=wrong, install_key=key)
    response = client.post("/api/v1/agent/feeds", json=sealed)
    assert response.status_code == 422 and "new license" in response.json()["message"]


def test_an_oversized_feed_is_413(client, enrolled):
    response = client.post("/api/v1/agent/feeds", content=b"{" + b" " * (8 * 1024 * 1024 + 10) + b"}",
                           headers={"Content-Type": "application/json"})
    assert response.status_code == 413


def test_opening_needs_a_reason_and_is_audited(client, auth, enrolled, owner_engine):
    customer, claims, install_id, key = enrolled
    sealed = _seal(claims, install_id, key)
    client.post("/api/v1/agent/feeds", json=sealed)
    url = f"/api/v1/customers/{customer['id']}/feeds/{sealed['header']['feedId']}/open"
    assert client.post(url, headers=auth, json={"reason": "short"}).status_code == 422
    assert client.post(url, headers=auth, json={"reason": " " * 12}).status_code == 422     # spaces are no reason
    opened = client.post(url, headers=auth, json={"reason": "Checking PLM row counts for support"})
    assert opened.status_code == 200 and opened.json()["data"]["payload"] == PAYLOAD
    with owner_engine.connect() as connection:
        detail = connection.execute(text("SELECT detail FROM audit_event WHERE action = 'feed_opened'")).scalar_one()
    assert detail["reason"] == "Checking PLM row counts for support" and "payload" not in detail


def test_feeds_list_with_kind_filter_and_no_content(client, auth, enrolled):
    customer, claims, install_id, key = enrolled
    for kind in ("customer_profile", "silo_metadata", "insights_actions", "memory_sample"):
        client.post("/api/v1/agent/feeds", json=_seal(claims, install_id, key, kind=kind))
    page = client.get(f"/api/v1/customers/{customer['id']}/feeds", headers=auth).json()["data"]
    assert page["total"] == 4 and "payload" not in str(page) and "ciphertext" not in str(page)
    one = client.get(f"/api/v1/customers/{customer['id']}/feeds", headers=auth,
                     params={"kind": "memory_sample"}).json()["data"]
    assert one["total"] == 1 and one["items"][0]["usage"] == USAGE


def test_feeds_are_append_only_for_the_app(enrolled, client):
    _, claims, install_id, key = enrolled
    client.post("/api/v1/agent/feeds", json=_seal(claims, install_id, key))
    engine = create_engine(APP_URL)
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT set_config('app.customer_id', '1', false)"))
            with pytest.raises(Exception, match="permission denied"):
                connection.execute(text("DELETE FROM feed"))
    finally:
        engine.dispose()


def test_the_customers_private_key_is_stored_only_wrapped(licensed, owner_engine):
    customer, _ = licensed
    with owner_engine.connect() as connection:
        connection.execute(text("SELECT set_config('app.customer_id', :c, false)"), {"c": str(customer["id"])})
        row = connection.execute(text("SELECT wrapped_private_key, root_key_id FROM customer_key")).one()
    assert len(base64.b64decode(row[0])) == 12 + 32 + 16 and len(row[1]) == 16


def test_refused_feeds_are_audited(client, enrolled, owner_engine):
    _, claims, install_id, _ = enrolled
    client.post("/api/v1/agent/feeds", json=_seal(claims, install_id, Ed25519PrivateKey.generate()))
    with owner_engine.connect() as connection:
        reasons = connection.execute(text("SELECT detail FROM audit_event WHERE action = 'feed_refused'")).scalars()
        assert any("signature" in d["reason"] for d in reasons)


def test_created_at_is_iso_with_zone(enrolled):
    _, claims, install_id, key = enrolled
    created = _seal(claims, install_id, key)["header"]["createdAt"]
    assert datetime.fromisoformat(created.replace("Z", "+00:00")).tzinfo == timezone.utc


def _suspend(client, auth, customer, status="suspended"):
    response = client.patch(f"/api/v1/customers/{customer['id']}", headers=auth, json={"status": status})
    assert response.status_code == 200, response.text


def test_a_suspended_customer_gets_no_enrollment_code_and_a_code_made_before_no_longer_links(client, auth, licensed):
    customer, claims = licensed
    code = _code(client, auth, customer["id"])
    _suspend(client, auth, customer)
    assert client.post(f"/api/v1/customers/{customer['id']}/enrollment-code", headers=auth).status_code == 409
    response, _ = _enroll(client, claims["sub"], code)
    assert response.status_code == 400                     # same answer as a wrong code
    _suspend(client, auth, customer, "active")
    response, _ = _enroll(client, claims["sub"], code)
    assert response.status_code == 200                     # the refusal did not spend the code


def test_feeds_from_a_suspended_customer_are_refused_with_403_and_audited(client, auth, enrolled):
    customer, claims, install_id, key = enrolled
    _suspend(client, auth, customer)
    response = client.post("/api/v1/agent/feeds", json=_seal(claims, install_id, key))
    assert response.status_code == 403 and "suspended" in response.json()["message"]
    audit = client.get("/api/v1/audit", headers=auth, params={"action": "feed_refused"}).json()["data"]["items"]
    assert any((row.get("detail") or {}).get("reason") == "customer suspended" for row in audit)
    _suspend(client, auth, customer, "active")
    assert client.post("/api/v1/agent/feeds", json=_seal(claims, install_id, key)).status_code == 200


def test_a_suspended_customer_learns_nothing_from_a_forged_feed(client, auth, enrolled):
    customer, claims, install_id, _ = enrolled
    _suspend(client, auth, customer)
    forged = _seal(claims, install_id, Ed25519PrivateKey.generate())
    assert client.post("/api/v1/agent/feeds", json=forged).status_code == 401          # signature first, not 403


def test_an_unknown_install_is_refused_without_writing_to_the_audit_trail(client, enrolled, owner_engine):
    import uuid
    _, claims, _, key = enrolled
    with owner_engine.connect() as connection:
        before = connection.execute(text("SELECT count(*) FROM audit_event")).scalar_one()
    assert client.post("/api/v1/agent/feeds", json=_seal(claims, str(uuid.uuid4()), key)).status_code == 401
    with owner_engine.connect() as connection:
        assert connection.execute(text("SELECT count(*) FROM audit_event")).scalar_one() == before


def test_the_same_feed_id_from_two_customers_is_stored_for_each(client, auth, enrolled):
    _, claims, install_id, key = enrolled
    first = _seal(claims, install_id, key)
    assert client.post("/api/v1/agent/feeds", json=first).status_code == 200
    other = client.post("/api/v1/customers", headers=auth, json={"name": "Second Retail Co"}).json()["data"]
    token = client.post(f"/api/v1/customers/{other['id']}/licenses", headers=auth, json={
        "validUntil": (date.today() + timedelta(days=365)).isoformat(), "seats": 5,
        "systems": ["plm"]}).json()["data"]["token"]
    other_claims = jwt.decode(token, options={"verify_signature": False})
    response, other_key = _enroll(client, other_claims["sub"], _code(client, auth, other["id"]))
    other_install = response.json()["data"]["installId"]
    same_id = _seal(other_claims, other_install, other_key, feed_id=first["header"]["feedId"])
    assert client.post("/api/v1/agent/feeds", json=same_id).status_code == 200          # no answer about customer A
