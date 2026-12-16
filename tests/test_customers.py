"""Customers: create, find, edit, suspend."""
import pytest


def _create(client, auth, name, **extra):
    return client.post("/api/v1/customers", headers=auth, json={"name": name, **extra})


def test_create_gives_a_random_customer_id_and_defaults(client, auth):
    data = _create(client, auth, "Acme Retail").json()["data"]
    assert data["status"] == "active" and data["syncIntervalDays"] == 30 and data["currentLicense"] is None
    assert len(data["customerId"]) == 36


def test_names_are_unique_ignoring_case_and_spacing(client, auth):
    _create(client, auth, "Acme Retail")
    response = _create(client, auth, "acme   RETAIL")
    assert response.status_code == 409 and "already exists" in response.json()["message"]


@pytest.mark.parametrize("body", [{"name": "A"}, {"name": " Acme"}, {"name": "Acme", "syncIntervalDays": 0},
                                  {"name": "Acme", "extra": 1}])
def test_bad_bodies_are_422(client, auth, body):
    assert client.post("/api/v1/customers", headers=auth, json=body).status_code == 422


def test_search_matches_part_of_the_name_and_treats_wildcards_literally(client, auth):
    for name in ("Acme Retail", "Beta Corp", "100% Cotton"):
        _create(client, auth, name)
    names = lambda q: [c["name"] for c in client.get("/api/v1/customers", headers=auth,  # noqa: E731
                                                     params={"q": q}).json()["data"]["items"]]
    assert names("ret") == ["Acme Retail"]
    assert names("%") == ["100% Cotton"]
    assert names("_") == []


def test_list_is_paginated(client, auth):
    for index in range(5):
        _create(client, auth, f"Customer {index}")
    page = client.get("/api/v1/customers", headers=auth, params={"page": 2, "pageSize": 2}).json()["data"]
    assert page["total"] == 5 and page["page"] == 2 and [c["name"] for c in page["items"]] == ["Customer 2",
                                                                                                "Customer 3"]
    assert client.get("/api/v1/customers", headers=auth, params={"pageSize": 101}).status_code == 422


def test_edit_and_suspend_then_filter_by_status(client, auth):
    customer = _create(client, auth, "Acme Retail").json()["data"]
    response = client.patch(f"/api/v1/customers/{customer['id']}", headers=auth,
                            json={"name": "Acme Stores", "syncIntervalDays": 14, "status": "suspended"})
    data = response.json()["data"]
    assert (data["name"], data["syncIntervalDays"], data["status"]) == ("Acme Stores", 14, "suspended")
    suspended = client.get("/api/v1/customers", headers=auth, params={"status": "suspended"}).json()["data"]
    assert suspended["total"] == 1


def test_renaming_onto_another_customers_name_is_409(client, auth):
    _create(client, auth, "Acme Retail")
    beta = _create(client, auth, "Beta Corp").json()["data"]
    assert client.patch(f"/api/v1/customers/{beta['id']}", headers=auth, json={"name": "ACME retail"}).status_code == 409


def test_an_empty_edit_is_400_and_unknown_customer_404(client, auth):
    customer = _create(client, auth, "Acme Retail").json()["data"]
    assert client.patch(f"/api/v1/customers/{customer['id']}", headers=auth, json={}).status_code == 400
    assert client.get("/api/v1/customers/999", headers=auth).status_code == 404
