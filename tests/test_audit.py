"""Audit log: every staff action is recorded, readable with filters, and never holds a secret."""
from sqlalchemy import text

from tests.conftest import PASSWORD, new_staff


def test_actions_are_listed_newest_first_with_actor_and_customer(client, auth):
    customer = client.post("/api/v1/customers", headers=auth, json={"name": "Acme Retail"}).json()["data"]
    client.patch(f"/api/v1/customers/{customer['id']}", headers=auth, json={"syncIntervalDays": 7})
    page = client.get("/api/v1/audit", headers=auth, params={"customerId": customer["id"]}).json()["data"]
    assert [item["action"] for item in page["items"]] == ["customer_updated", "customer_created"]
    assert page["items"][0]["actor"]["name"] == "Brion" and page["items"][0]["customerName"] == "Acme Retail"
    assert page["items"][0]["detail"]["before"] == {"syncIntervalDays": 30}


def test_filter_by_action(client, auth):
    client.post("/api/v1/customers", headers=auth, json={"name": "Acme Retail"})
    page = client.get("/api/v1/audit", headers=auth, params={"action": "sign_in_succeeded"}).json()["data"]
    assert page["total"] == 1
    assert client.get("/api/v1/audit", headers=auth, params={"action": "made_up"}).status_code == 422


def test_no_password_code_or_token_reaches_the_audit_log(client, auth, owner_engine):
    created = client.post("/api/v1/staff", headers=auth, json=new_staff(owner_engine, "ana@vividnexus.example"))
    temporary = created.json()["data"]["temporaryPassword"]
    client.post("/api/v1/auth/login", json={"email": "ana@vividnexus.example", "password": "wrong password here"})
    with owner_engine.connect() as connection:
        details = " ".join(str(d) for d in connection.execute(text("SELECT detail FROM audit_event")).scalars())
    for word in (temporary, PASSWORD, "temporaryPassword", "currentPassword", "wrong password here", "'token'", "'secret'", "'code'"):
        assert word not in details
