"""License check-in and lease (ADR-006): a signed install check-in gets a signed lease, `active` or `suspended`."""
import base64
import os
import uuid
from datetime import date, datetime, timedelta, timezone

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import text

from app.modules.feeds import envelope as env
from tests.test_feeds import _code, _enroll

# The lease as ADPI reads it (ADPI `app/modules/license/lease.py`): the contract between the two repositories.
LEASE_ALGORITHM, LEASE_ISSUER, LEASE_AUDIENCE = "EdDSA", "vividnexus-cms", "adpi-lease"
LEASE_REQUIRED = ("iss", "aud", "sub", "jti", "iat", "exp", "installId", "licenseId", "status", "nonce")
LICENSE_AUDIENCE = "adpi-onprem"
URL = "/api/v1/agent/check-in"


def adpi_reads_lease(token: str, public_key_pem: str) -> dict:
    return jwt.decode(token, public_key_pem, algorithms=[LEASE_ALGORITHM], issuer=LEASE_ISSUER,
                      audience=LEASE_AUDIENCE, options={"require": list(LEASE_REQUIRED)})


def _now_z(shift: timedelta = timedelta(0)) -> str:
    return (datetime.now(timezone.utc) + shift).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _issue(client, auth, customer_id, **extra):
    response = client.post(f"/api/v1/customers/{customer_id}/licenses", headers=auth, json={
        "validUntil": (date.today() + timedelta(days=365)).isoformat(), "seats": 10, "systems": ["plm"], **extra})
    assert response.status_code == 201, response.text
    return response.json()["data"]


def _link(client, auth, name):
    """A customer with a license and a linked install; returns (customer, claims, install id, install key)."""
    customer = client.post("/api/v1/customers", headers=auth, json={"name": name}).json()["data"]
    claims = jwt.decode(_issue(client, auth, customer["id"])["token"], options={"verify_signature": False})
    response, key = _enroll(client, claims["sub"], _code(client, auth, customer["id"]))
    assert response.status_code == 200, response.text
    return customer, claims, response.json()["data"]["installId"], key


@pytest.fixture
def linked(client, auth):
    return _link(client, auth, "Lease Retail Co")


def _body(claims, install_id, key, *, sent_at=None, nonce=None, signer=None, **override):
    body = {"v": 1, "customerId": claims["sub"], "installId": install_id, "licenseId": claims["jti"],
            "sentAt": sent_at or _now_z(), "nonce": nonce or base64.b64encode(os.urandom(16)).decode()}
    body.update(override)
    message = env.check_in_message(body["customerId"], body["installId"], body["licenseId"], body["sentAt"],
                                   body["nonce"])
    body["signature"] = env.b64e((signer or key).sign(message))
    return body


def _public_key(client, auth) -> str:
    return client.get("/api/v1/licenses/signing-key", headers=auth).json()["data"]["publicKeyPem"]


def _audit(owner_engine, action):
    with owner_engine.connect() as connection:
        return connection.execute(text("SELECT detail FROM audit_event WHERE action = :a ORDER BY id"),
                                  {"a": action}).scalars().all()


def _audit_count(owner_engine) -> int:
    with owner_engine.connect() as connection:
        return connection.execute(text("SELECT count(*) FROM audit_event")).scalar_one()


def _set_status(client, auth, customer, status):
    assert client.patch(f"/api/v1/customers/{customer['id']}", headers=auth,
                        json={"status": status}).status_code == 200


def test_an_active_customer_gets_a_lease_that_verifies_as_adpi_reads_it(client, auth, linked, settings):
    _, claims, install_id, key = linked
    body = _body(claims, install_id, key)
    response = client.post(URL, json=body)
    assert response.status_code == 200, response.text
    data = response.json()["data"]
    lease = adpi_reads_lease(data["lease"], _public_key(client, auth))
    assert lease["sub"] == claims["sub"] and lease["installId"] == install_id
    assert lease["licenseId"] == claims["jti"] and lease["nonce"] == body["nonce"]
    assert lease["status"] == data["status"] == "active"
    assert lease["exp"] - lease["iat"] == settings.lease_days * 86400
    assert str(uuid.UUID(lease["jti"])) == lease["jti"]
    assert set(data) == {"lease", "status", "leaseExpiresAt", "nextCheckInAt"}
    expires = datetime.fromisoformat(data["leaseExpiresAt"].replace("Z", "+00:00"))
    assert data["leaseExpiresAt"].endswith("Z") and int(expires.timestamp()) == lease["exp"]
    next_at = datetime.fromisoformat(data["nextCheckInAt"].replace("Z", "+00:00"))
    assert data["nextCheckInAt"].endswith("Z")
    assert int(next_at.timestamp()) - lease["iat"] == settings.check_in_minutes * 60


def test_a_suspended_customer_gets_a_signed_suspended_lease_not_a_403(client, auth, linked):
    customer, claims, install_id, key = linked
    _set_status(client, auth, customer, "suspended")
    response = client.post(URL, json=_body(claims, install_id, key))
    assert response.status_code == 200, response.text
    lease = adpi_reads_lease(response.json()["data"]["lease"], _public_key(client, auth))
    assert lease["status"] == response.json()["data"]["status"] == "suspended"


def test_reactivating_the_customer_brings_an_active_lease_again(client, auth, linked, owner_engine):
    customer, claims, install_id, key = linked
    _set_status(client, auth, customer, "suspended")
    assert client.post(URL, json=_body(claims, install_id, key)).json()["data"]["status"] == "suspended"
    _set_status(client, auth, customer, "active")
    assert client.post(URL, json=_body(claims, install_id, key)).json()["data"]["status"] == "active"
    changes = [(d["from"], d["to"]) for d in _audit(owner_engine, "lease_status_changed")]
    assert changes == [(None, "suspended"), ("suspended", "active")]


def test_status_changes_are_audited_once_not_every_check_in(client, linked, owner_engine):
    _, claims, install_id, key = linked
    for _ in range(2):
        assert client.post(URL, json=_body(claims, install_id, key)).status_code == 200
    details = _audit(owner_engine, "lease_status_changed")
    assert details == [{"installId": install_id, "from": None, "to": "active"}]


def test_a_signature_by_another_key_is_401_and_audited(client, linked, owner_engine):
    _, claims, install_id, key = linked
    body = _body(claims, install_id, key, signer=Ed25519PrivateKey.generate())
    response = client.post(URL, json=body)
    assert response.status_code == 401 and "signature" in response.json()["message"]
    assert any("signature" in d["reason"] for d in _audit(owner_engine, "check_in_refused"))


def test_a_changed_field_breaks_the_signature(client, linked):
    _, claims, install_id, key = linked
    body = _body(claims, install_id, key)
    body["licenseId"] = str(uuid.uuid4())
    assert client.post(URL, json=body).status_code == 401


def test_a_suspended_customer_learns_nothing_from_a_forged_check_in(client, auth, linked):
    customer, claims, install_id, key = linked
    _set_status(client, auth, customer, "suspended")
    forged = _body(claims, install_id, key, signer=Ed25519PrivateKey.generate())
    assert client.post(URL, json=forged).status_code == 401


@pytest.mark.parametrize("who", ["unknown install", "unknown customer"])
def test_an_unknown_install_or_customer_is_401_and_not_audited(client, linked, owner_engine, who):
    _, claims, install_id, key = linked
    override = {"installId": str(uuid.uuid4())} if who == "unknown install" else {"customerId": str(uuid.uuid4())}
    before = _audit_count(owner_engine)
    response = client.post(URL, json=_body(claims, install_id, key, **override))
    assert response.status_code == 401 and "Link this ADPI again" in response.json()["message"]
    assert _audit_count(owner_engine) == before


def test_a_revoked_install_is_401_and_not_audited(client, auth, linked, owner_engine):
    customer, claims, install_id, key = linked
    client.post(f"/api/v1/customers/{customer['id']}/installs/{install_id}/revoke", headers=auth)
    before = _audit_count(owner_engine)
    assert client.post(URL, json=_body(claims, install_id, key)).status_code == 401
    assert _audit_count(owner_engine) == before


@pytest.mark.parametrize("sent_at, reason", [
    (-11, "too far from now"),
    (11, "too far from now"),
    ("2026-12-10T08:00:00", "not an ISO time with a zone"),
    ("yesterday", "not an ISO time with a zone"),
])
def test_sent_at_must_be_a_zoned_time_close_to_now(client, linked, owner_engine, sent_at, reason):
    _, claims, install_id, key = linked
    if isinstance(sent_at, int):                # minutes from now, worked out when the test runs
        sent_at = _now_z(timedelta(minutes=sent_at))
    response = client.post(URL, json=_body(claims, install_id, key, sent_at=sent_at))
    assert response.status_code == 422 and reason in response.json()["message"]
    assert any(reason in d["reason"] for d in _audit(owner_engine, "check_in_refused"))


def test_sent_at_a_few_minutes_off_is_accepted(client, linked):
    _, claims, install_id, key = linked
    assert client.post(URL, json=_body(claims, install_id, key, sent_at=_now_z(timedelta(minutes=-8)))
                       ).status_code == 200


@pytest.mark.parametrize("change", [
    {"extra": "field"},
    {"v": "1"},
    {"v": 2},
    {"v": True},
    {"licenseId": 12345},
    {"licenseId": ""},
    {"licenseId": "a|b"},
    {"installId": "NOT-A-UUID"},
    {"nonce": "short=="},
    {"signature": "x"},
])
def test_unknown_keys_and_wrong_types_are_422_not_coerced(client, linked, change):
    _, claims, install_id, key = linked
    body = {**_body(claims, install_id, key), **change}
    assert client.post(URL, json=body).status_code == 422


def test_a_missing_field_is_422(client, linked):
    _, claims, install_id, key = linked
    body = _body(claims, install_id, key)
    del body["nonce"]
    assert client.post(URL, json=body).status_code == 422


def test_no_signing_key_is_503_after_the_install_proved_itself(client, app, linked):
    _, claims, install_id, key = linked
    app.state.license_signer = None
    assert client.post(URL, json=_body(claims, install_id, key)).status_code == 503


def test_a_lease_is_never_a_license_and_a_license_never_a_lease(client, auth, linked):
    customer, claims, install_id, key = linked
    public_key = _public_key(client, auth)
    lease = client.post(URL, json=_body(claims, install_id, key)).json()["data"]["lease"]
    with pytest.raises(jwt.InvalidAudienceError):
        jwt.decode(lease, public_key, algorithms=["EdDSA"], issuer=LEASE_ISSUER, audience=LICENSE_AUDIENCE)
    license_token = _issue(client, auth, customer["id"])["token"]
    with pytest.raises(jwt.InvalidAudienceError):
        jwt.decode(license_token, public_key, algorithms=["EdDSA"], issuer=LEASE_ISSUER, audience=LEASE_AUDIENCE)
    with pytest.raises(jwt.InvalidTokenError):
        adpi_reads_lease(license_token, public_key)


def test_the_install_list_and_customer_show_the_latest_check_in(client, auth, linked):
    customer, claims, install_id, key = linked
    before = client.get(f"/api/v1/customers/{customer['id']}/installs", headers=auth).json()["data"][0]
    assert (before["lastCheckInAt"], before["leaseStatus"], before["leaseExpiresAt"]) == (None, None, None)
    data = client.post(URL, json=_body(claims, install_id, key)).json()["data"]
    after = client.get(f"/api/v1/customers/{customer['id']}/installs", headers=auth).json()["data"][0]
    assert after["lastCheckInAt"] and after["leaseStatus"] == "active"
    assert datetime.fromisoformat(after["leaseExpiresAt"].replace("Z", "+00:00")) == datetime.fromisoformat(
        data["leaseExpiresAt"].replace("Z", "+00:00"))
    shown = client.get(f"/api/v1/customers/{customer['id']}", headers=auth).json()["data"]["install"]
    assert shown["installId"] == install_id and shown["leaseStatus"] == "active" and shown["lastCheckInAt"]


def test_one_customers_install_cannot_check_in_as_another_customer(client, auth, linked):
    _, claims_a, install_a, key_a = linked
    _, claims_b, _, _ = _link(client, auth, "Second Lease Co")
    response = client.post(URL, json=_body(claims_a, install_a, key_a, customerId=claims_b["sub"]))
    assert response.status_code == 401 and "Link this ADPI again" in response.json()["message"]


def test_check_in_has_a_rate_limit(client, linked):
    from app.core.rate_limit import limiter
    _, claims, install_id, key = linked
    limiter.enabled = True
    try:
        codes = [client.post(URL, json=_body(claims, install_id, key)).status_code for _ in range(31)]
    finally:
        limiter.enabled = False
    assert codes[:30] == [200] * 30 and codes[30] == 429


def test_a_license_requires_check_in_by_default_with_lease_days_from_the_setting(client, auth, settings):
    customer = client.post("/api/v1/customers", headers=auth, json={"name": "Default Lease Co"}).json()["data"]
    issued = _issue(client, auth, customer["id"])
    claims = jwt.decode(issued["token"], options={"verify_signature": False})
    assert claims["leaseDays"] == settings.lease_days and issued["license"]["requiresCheckIn"] is True
    page = client.get(f"/api/v1/customers/{customer['id']}/licenses", headers=auth).json()["data"]
    assert page["items"][0]["requiresCheckIn"] is True


def test_an_offline_license_has_no_lease_days(client, auth):
    customer = client.post("/api/v1/customers", headers=auth, json={"name": "Air Gapped Co"}).json()["data"]
    issued = _issue(client, auth, customer["id"], requiresCheckIn=False)
    claims = jwt.decode(issued["token"], options={"verify_signature": False})
    assert "leaseDays" not in claims and issued["license"]["requiresCheckIn"] is False


@pytest.mark.parametrize("name, value", [("LEASE_DAYS", "0"), ("LEASE_DAYS", "31"), ("LEASE_DAYS", "seven"),
                                         ("CHECK_IN_MINUTES", "4"), ("CHECK_IN_MINUTES", "1441")])
def test_lease_settings_outside_their_range_stop_the_start(monkeypatch, name, value):
    from app.config import load_settings
    monkeypatch.setenv("JWT_SECRET", "x" * 40)
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://u:p@127.0.0.1/x_test")
    monkeypatch.setenv("TOTP_ENCRYPTION_KEY", "k")
    monkeypatch.setenv(name, value)
    with pytest.raises(RuntimeError, match=name):
        load_settings()


def test_lease_settings_default_to_seven_days_and_an_hour(monkeypatch):
    from app.config import load_settings
    monkeypatch.setenv("JWT_SECRET", "x" * 40)
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://u:p@127.0.0.1/x_test")
    monkeypatch.setenv("TOTP_ENCRYPTION_KEY", "k")
    monkeypatch.delenv("LEASE_DAYS", raising=False)
    monkeypatch.delenv("CHECK_IN_MINUTES", raising=False)
    loaded = load_settings()
    assert (loaded.lease_days, loaded.check_in_minutes) == (7, 60)
