"""Roles and permissions (ADR-007): what each role may do, and the rules that stop anyone gaining access they were
not given."""
from sqlalchemy import text

from app.core.enums import SystemRole
from app.core.permissions import Permission
from tests.conftest import PASSWORD, add_staff, new_staff, role_id, sign_in

ROLES = "/api/v1/access/roles"


def _auth(client, engine, staff) -> dict:
    return {"Authorization": f"Bearer {sign_in(client, engine, staff)}"}


def _custom_role(client, auth, name: str, permissions: list[str]) -> dict:
    response = client.post(ROLES, headers=auth, json={"name": name, "permissions": permissions,
                                                      "currentPassword": PASSWORD})
    assert response.status_code == 201, response.text
    return response.json()["data"]


# ---------- what each role may do ----------

def test_the_super_admin_sees_the_catalogue_and_the_four_system_roles(client, auth):
    catalogue = client.get("/api/v1/access/catalogue", headers=auth).json()["data"]
    assert {entry["key"] for entry in catalogue} == {str(key) for key in Permission}
    roles = client.get(ROLES, headers=auth).json()["data"]
    assert [role["key"] for role in roles] == ["super_admin", "license_manager", "support", "auditor"]
    assert roles[0]["staffCount"] == 1 and roles[0]["isLocked"] is True


def test_support_can_look_but_not_change(client, owner_engine, auth):
    customer = client.post("/api/v1/customers", headers=auth, json={"name": "Acme Retail"}).json()["data"]
    support = _auth(client, owner_engine, add_staff(owner_engine, "priya@vividnexus.example",
                                                    role=SystemRole.SUPPORT))
    assert client.get("/api/v1/customers", headers=support).status_code == 200
    assert client.get(f"/api/v1/customers/{customer['id']}/licenses", headers=support).status_code == 200
    assert client.post("/api/v1/customers", headers=support, json={"name": "Other"}).status_code == 403
    assert client.post(f"/api/v1/customers/{customer['id']}/enrollment-code", headers=support).status_code == 403
    assert client.get("/api/v1/staff", headers=support).status_code == 403
    assert client.get("/api/v1/audit", headers=support).status_code == 403


def test_signed_in_permissions_are_the_roles_own(client, owner_engine):
    auditor = _auth(client, owner_engine, add_staff(owner_engine, "kim@vividnexus.example", role=SystemRole.AUDITOR))
    me = client.get("/api/v1/auth/me", headers=auditor).json()["data"]
    assert me["role"] == "auditor" and me["permissions"] == sorted([Permission.AUDIT_VIEW, Permission.CUSTOMERS_VIEW])


def test_the_license_manager_cannot_open_a_feed_or_manage_staff(client, owner_engine, auth):
    customer = client.post("/api/v1/customers", headers=auth, json={"name": "Acme Retail"}).json()["data"]
    manager = _auth(client, owner_engine, add_staff(owner_engine, "ravi@vividnexus.example",
                                                    role=SystemRole.LICENSE_MANAGER))
    feed = "00000000-0000-0000-0000-000000000001"
    opened = client.post(f"/api/v1/customers/{customer['id']}/feeds/{feed}/open", headers=manager,
                         json={"reason": "checking the sample for a ticket"})
    assert opened.status_code == 403
    assert client.post("/api/v1/staff", headers=manager,
                       json=new_staff(owner_engine, "x@vividnexus.example")).status_code == 403


# ---------- creating and editing roles ----------

def test_a_role_change_needs_the_current_password(client, auth):
    response = client.post(ROLES, headers=auth, json={"name": "Billing", "permissions": [Permission.CUSTOMERS_VIEW],
                                                      "currentPassword": "not my password"})
    assert response.status_code == 400


def test_unknown_permissions_and_the_wildcard_are_refused(client, auth):
    unknown = client.post(ROLES, headers=auth, json={"name": "Billing", "permissions": ["MADE:UP:KEY"],
                                                     "currentPassword": PASSWORD})
    assert unknown.status_code == 400
    wildcard = client.post(ROLES, headers=auth, json={"name": "Billing", "permissions": ["*"],
                                                      "currentPassword": PASSWORD})
    assert wildcard.status_code == 403


def test_role_names_are_unique_ignoring_case(client, auth):
    _custom_role(client, auth, "Billing", [Permission.CUSTOMERS_VIEW])
    again = client.post(ROLES, headers=auth, json={"name": "billing", "permissions": [Permission.CUSTOMERS_VIEW],
                                                   "currentPassword": PASSWORD})
    assert again.status_code == 409


def test_the_super_admin_role_and_system_role_names_cannot_change(client, owner_engine, auth):
    super_admin, support = role_id(owner_engine), role_id(owner_engine, SystemRole.SUPPORT)
    assert client.patch(f"{ROLES}/{super_admin}", headers=auth,
                        json={"permissions": [Permission.CUSTOMERS_VIEW], "currentPassword": PASSWORD}).status_code == 409
    assert client.patch(f"{ROLES}/{support}", headers=auth,
                        json={"name": "Helpdesk", "currentPassword": PASSWORD}).status_code == 409
    assert client.post(f"{ROLES}/{support}/delete", headers=auth,
                       json={"currentPassword": PASSWORD}).status_code == 409


def test_a_role_still_held_cannot_be_deleted_and_an_empty_one_can(client, owner_engine, auth):
    billing = _custom_role(client, auth, "Billing", [Permission.CUSTOMERS_VIEW])
    holder = add_staff(owner_engine, "ana@vividnexus.example", role=billing["id"])
    confirm = {"currentPassword": PASSWORD}
    assert client.post(f"{ROLES}/{billing['id']}/delete", headers=auth, json=confirm).status_code == 409
    with owner_engine.begin() as connection:
        connection.execute(text("DELETE FROM staff_user WHERE id = :id"), {"id": holder.id})
    assert client.post(f"{ROLES}/{billing['id']}/delete", headers=auth, json=confirm).status_code == 200


def test_changing_a_roles_permissions_signs_its_holders_out(client, owner_engine, auth):
    billing = _custom_role(client, auth, "Billing", [Permission.CUSTOMERS_VIEW])
    holder = _auth(client, owner_engine, add_staff(owner_engine, "ana@vividnexus.example", role=billing["id"]))
    assert client.get("/api/v1/customers", headers=holder).status_code == 200
    changed = client.patch(f"{ROLES}/{billing['id']}", headers=auth,
                           json={"permissions": [Permission.AUDIT_VIEW], "currentPassword": PASSWORD})
    assert changed.status_code == 200
    assert client.get("/api/v1/customers", headers=holder).status_code == 401


# ---------- no escalation ----------

def _access_lead(client, owner_engine, auth) -> tuple[dict, dict]:
    """A custom role that may manage roles and staff, but holds no feed or license permission."""
    lead_role = _custom_role(client, auth, "Access lead", [
        Permission.ROLES_VIEW, Permission.ROLES_MANAGE, Permission.USERS_ASSIGN, Permission.STAFF_VIEW,
        Permission.STAFF_MANAGE, Permission.CUSTOMERS_VIEW])
    lead = _auth(client, owner_engine, add_staff(owner_engine, "lead@vividnexus.example", role=lead_role["id"]))
    return lead_role, lead


def test_nobody_grants_a_permission_they_do_not_hold(client, owner_engine, auth):
    _, lead = _access_lead(client, owner_engine, auth)
    response = client.post(ROLES, headers=lead, json={"name": "Peek", "permissions": [Permission.FEEDS_DECRYPT],
                                                      "currentPassword": PASSWORD})
    assert response.status_code == 403


def test_nobody_gives_a_role_as_senior_as_their_own(client, owner_engine, auth):
    _, lead = _access_lead(client, owner_engine, auth)
    ana = add_staff(owner_engine, "ana@vividnexus.example", role=SystemRole.AUDITOR)
    for key in (SystemRole.SUPER_ADMIN, SystemRole.SUPPORT):
        response = client.put(f"/api/v1/staff/{ana.id}/role", headers=lead,
                              json={"roleId": role_id(owner_engine, key), "currentPassword": PASSWORD})
        assert response.status_code == 403


def test_nobody_manages_someone_more_senior(client, owner_engine, auth, admin):
    _, lead = _access_lead(client, owner_engine, auth)
    assert client.patch(f"/api/v1/staff/{admin.id}", headers=lead, json={"isActive": False}).status_code == 403
    assert client.post(f"/api/v1/staff/{admin.id}/reset-2fa", headers=lead).status_code == 403


def test_nobody_changes_their_own_role_or_edits_the_role_they_hold(client, owner_engine, auth, admin):
    response = client.put(f"/api/v1/staff/{admin.id}/role", headers=auth,
                          json={"roleId": role_id(owner_engine, SystemRole.SUPPORT), "currentPassword": PASSWORD})
    assert response.status_code == 403
    lead_role, lead = _access_lead(client, owner_engine, auth)
    edited = client.patch(f"{ROLES}/{lead_role['id']}", headers=lead,
                          json={"description": "mine now", "currentPassword": PASSWORD})
    assert edited.status_code == 403


# ---------- giving a role ----------

def test_a_new_staff_member_gets_the_chosen_role(client, owner_engine, auth):
    created = client.post("/api/v1/staff", headers=auth,
                          json=new_staff(owner_engine, "ana@vividnexus.example", role=SystemRole.LICENSE_MANAGER))
    assert created.status_code == 201
    assert created.json()["data"]["user"]["role"] == "license_manager"


def test_a_role_change_signs_them_out_and_is_audited_with_before_and_after(client, owner_engine, auth):
    ana = add_staff(owner_engine, "ana@vividnexus.example", role=SystemRole.SUPPORT)
    theirs = _auth(client, owner_engine, ana)
    response = client.put(f"/api/v1/staff/{ana.id}/role", headers=auth,
                          json={"roleId": role_id(owner_engine, SystemRole.LICENSE_MANAGER),
                                "currentPassword": PASSWORD})
    assert response.status_code == 200 and response.json()["data"]["role"] == "license_manager"
    assert client.get("/api/v1/auth/me", headers=theirs).status_code == 401
    page = client.get("/api/v1/audit", headers=auth, params={"action": "staff_role_changed"}).json()["data"]
    detail = page["items"][0]["detail"]
    assert detail["before"]["role"] == "Support" and detail["after"]["role"] == "License Manager"
