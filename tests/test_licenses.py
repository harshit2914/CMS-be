"""Issuing licenses (ADR-004): the token must verify exactly as ADPI on-prem verifies it (ADPI ADR-006)."""
from datetime import date, timedelta

import jwt
import pytest
from sqlalchemy import text

from tests.conftest import add_staff

# Copied from ADPI's app/modules/license/token.py: the contract between the two repositories.
ADPI_ALGORITHM, ADPI_ISSUER, ADPI_AUDIENCE = "EdDSA", "vividnexus-cms", "adpi-onprem"
ADPI_REQUIRED = ("iss", "aud", "sub", "jti", "iat", "exp", "customerName", "graceDays", "seats")


def adpi_reads(token: str, public_key_pem: str) -> dict:
    return jwt.decode(token, public_key_pem, algorithms=[ADPI_ALGORITHM], issuer=ADPI_ISSUER,
                      audience=ADPI_AUDIENCE, options={"require": list(ADPI_REQUIRED), "verify_exp": False})


@pytest.fixture
def customer(client, auth):
    response = client.post("/api/v1/customers", headers=auth, json={"name": "Acme Retail", "industry": "Apparel"})
    return response.json()["data"]


def _issue(client, auth, customer_id, days=365, **extra):
    body = {"validUntil": (date.today() + timedelta(days=days)).isoformat(), "seats": 50, "systems": ["plm", "erp"],
            **extra}
    return client.post(f"/api/v1/customers/{customer_id}/licenses", headers=auth, json=body)


def test_an_issued_license_verifies_with_adpis_rules_and_the_published_key(client, auth, customer):
    response = _issue(client, auth, customer["id"], graceDays=10, note="First year")
    assert response.status_code == 201, response.text
    data = response.json()["data"]
    key = client.get("/api/v1/licenses/signing-key", headers=auth).json()["data"]
    claims = adpi_reads(data["token"], key["publicKeyPem"])
    assert claims["sub"] == customer["customerId"]
    assert claims["jti"] == data["license"]["licenseId"]
    assert (claims["customerName"], claims["graceDays"], claims["seats"]) == ("Acme Retail", 10, 50)
    assert claims["systems"] == ["plm", "erp"] and claims["exp"] > claims["iat"]
    assert data["fileName"] == f"acme-retail-{(date.today() + timedelta(days=365)).isoformat()}.lic"
    assert key["algorithm"] == "EdDSA" and len(key["fingerprint"].split(":")) == 8


def test_a_changed_token_does_not_verify(client, auth, customer):
    token = _issue(client, auth, customer["id"]).json()["data"]["token"]
    header, payload, signature = token.split(".")
    forged = f"{header}.{payload[:-2]}AA.{signature}"
    key = client.get("/api/v1/licenses/signing-key", headers=auth).json()["data"]["publicKeyPem"]
    with pytest.raises(jwt.InvalidTokenError):
        adpi_reads(forged, key)


def test_the_customer_shows_its_current_license(client, auth, customer):
    first = _issue(client, auth, customer["id"], days=100).json()["data"]["license"]
    second = _issue(client, auth, customer["id"], days=400).json()["data"]["license"]
    current = client.get(f"/api/v1/customers/{customer['id']}", headers=auth).json()["data"]["currentLicense"]
    assert current["licenseId"] == second["licenseId"] and current["seats"] == 50
    page = client.get(f"/api/v1/customers/{customer['id']}/licenses", headers=auth).json()["data"]
    assert page["total"] == 2
    assert [(item["licenseId"], item["isCurrent"]) for item in page["items"]] == [
        (second["licenseId"], True), (first["licenseId"], False)]
    assert page["items"][0]["issuedBy"]["name"] == "Brion"


def test_a_license_ending_before_the_current_one_is_refused(client, auth, customer):
    _issue(client, auth, customer["id"], days=400)
    response = _issue(client, auth, customer["id"], days=200)
    assert response.status_code == 409 and "before the current one" in response.json()["message"]


@pytest.mark.parametrize("days, message", [(0, "after today"), (-5, "after today"), (365 * 3 + 5, "at most 3")])
def test_valid_until_must_be_in_range(client, auth, customer, days, message):
    response = _issue(client, auth, customer["id"], days=days)
    assert response.status_code == 422 and message in response.json()["message"]


@pytest.mark.parametrize("systems, status", [(["plm", "nope"], 422), (["plm", "PLM"], 422), ([], 422),
                                             (["mes"], 422), (["files"], 422)])
def test_systems_must_be_known_and_listed_once(client, auth, customer, systems, status):
    assert _issue(client, auth, customer["id"], systems=systems).status_code == status


@pytest.mark.parametrize("field, value", [("seats", 0), ("seats", 10_001), ("graceDays", 91), ("graceDays", -1)])
def test_seats_and_grace_have_limits(client, auth, customer, field, value):
    assert _issue(client, auth, customer["id"], **{field: value}).status_code == 422


def test_a_suspended_customer_gets_no_license(client, auth, customer):
    client.patch(f"/api/v1/customers/{customer['id']}", headers=auth, json={"status": "suspended"})
    response = _issue(client, auth, customer["id"])
    assert response.status_code == 409 and "suspended" in response.json()["message"]


def test_no_signing_key_means_503_not_a_crash(client, app, auth, customer):
    app.state.license_signer = None
    assert _issue(client, auth, customer["id"]).status_code == 503
    assert client.get("/api/v1/licenses/signing-key", headers=auth).status_code == 503


def test_download_again_gives_the_same_token_and_is_audited(client, auth, customer, owner_engine):
    issued = _issue(client, auth, customer["id"]).json()["data"]
    url = f"/api/v1/customers/{customer['id']}/licenses/{issued['license']['licenseId']}/file"
    again = client.get(url, headers=auth).json()["data"]
    assert again == {"fileName": issued["fileName"], "token": issued["token"]}
    with owner_engine.connect() as connection:
        details = connection.execute(text("SELECT detail FROM audit_event WHERE action IN "
                                          "('license_issued', 'license_downloaded')")).scalars().all()
    assert len(details) == 2 and all("token" not in detail for detail in details)


def test_a_license_cannot_be_downloaded_through_another_customer(client, auth, customer):
    other = client.post("/api/v1/customers", headers=auth, json={"name": "Beta Corp"}).json()["data"]
    issued = _issue(client, auth, customer["id"]).json()["data"]
    url = f"/api/v1/customers/{other['id']}/licenses/{issued['license']['licenseId']}/file"
    assert client.get(url, headers=auth).status_code == 404
    assert client.get(f"/api/v1/customers/{other['id']}/licenses", headers=auth).json()["data"]["total"] == 0


def test_options_list_the_limits(client, auth):
    data = client.get("/api/v1/licenses/options", headers=auth).json()["data"]
    assert data["maxGraceDays"] == 90 and data["maxSeats"] == 10_000
    assert data["systemTypes"] == ["plm", "erp", "scm", "pim"]  # ADPI's four systems, in its display order


def test_unknown_customer_is_404(client, auth):
    assert _issue(client, auth, 999).status_code == 404


def test_another_staff_members_issue_is_attributed_to_them(client, owner_engine, customer):
    from tests.conftest import sign_in
    other = add_staff(owner_engine, "brion2@vividnexus.example")
    headers = {"Authorization": f"Bearer {sign_in(client, owner_engine, other)}"}
    item = _issue(client, headers, customer["id"]).json()["data"]["license"]
    assert item["issuedBy"]["id"] == other.id
