"""Staff accounts: temporary passwords, deactivation, resets."""
import pyotp

from tests.conftest import PASSWORD, add_staff, new_staff, sign_in


def test_a_new_staff_member_signs_in_with_the_temporary_password_and_must_enroll_and_change_it(client, auth,
                                                                                               owner_engine):
    created = client.post("/api/v1/staff", headers=auth, json=new_staff(owner_engine, "Ana@VividNexus.example"))
    assert created.status_code == 201
    data = created.json()["data"]
    assert data["user"]["email"] == "ana@vividnexus.example" and data["user"]["mustChangePassword"] is True
    step = client.post("/api/v1/auth/login", json={"email": "ana@vividnexus.example",
                                                   "password": data["temporaryPassword"]}).json()["data"]
    assert step["step"] == "enroll"
    session = client.post("/api/v1/auth/totp", json={"challenge": step["challenge"],
                                                     "code": pyotp.TOTP(step["enrollment"]["secret"]).now()})
    assert session.json()["data"]["user"]["mustChangePassword"] is True


def test_the_temporary_password_is_never_listed(client, auth, owner_engine):
    client.post("/api/v1/staff", headers=auth, json=new_staff(owner_engine, "ana@vividnexus.example"))
    listed = client.get("/api/v1/staff", headers=auth).json()["data"]
    assert listed["total"] == 2 and "temporaryPassword" not in str(listed)


def test_duplicate_email_is_409(client, auth, admin, owner_engine):
    assert client.post("/api/v1/staff", headers=auth, json=new_staff(owner_engine, admin.email)).status_code == 409


def test_you_cannot_deactivate_or_reset_yourself(client, auth, admin):
    assert client.patch(f"/api/v1/staff/{admin.id}", headers=auth, json={"isActive": False}).status_code == 400
    assert client.post(f"/api/v1/staff/{admin.id}/reset-password", headers=auth).status_code == 400
    assert client.post(f"/api/v1/staff/{admin.id}/reset-2fa", headers=auth).status_code == 400


def test_deactivating_ends_their_sessions_at_once(client, owner_engine, auth):
    other = add_staff(owner_engine, "ana@vividnexus.example")
    their = {"Authorization": f"Bearer {sign_in(client, owner_engine, other)}"}
    assert client.patch(f"/api/v1/staff/{other.id}", headers=auth, json={"isActive": False}).status_code == 200
    assert client.get("/api/v1/auth/me", headers=their).status_code == 401
    assert client.post("/api/v1/auth/login", json={"email": other.email, "password": PASSWORD}).status_code == 401


def test_reset_2fa_makes_them_enroll_again(client, owner_engine, auth):
    other = add_staff(owner_engine, "ana@vividnexus.example")
    response = client.post(f"/api/v1/staff/{other.id}/reset-2fa", headers=auth)
    assert response.status_code == 200 and response.json()["data"]["totpEnabled"] is False
    step = client.post("/api/v1/auth/login", json={"email": other.email, "password": PASSWORD}).json()["data"]
    assert step["step"] == "enroll"


def test_reset_password_gives_a_new_temporary_one(client, owner_engine, auth):
    other = add_staff(owner_engine, "ana@vividnexus.example")
    temporary = client.post(f"/api/v1/staff/{other.id}/reset-password", headers=auth).json()["data"]
    assert client.post("/api/v1/auth/login", json={"email": other.email, "password": PASSWORD}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"email": other.email,
                                                   "password": temporary["temporaryPassword"]}).status_code == 200


def test_unknown_staff_is_404(client, auth):
    assert client.patch("/api/v1/staff/999", headers=auth, json={"name": "X"}).status_code == 404
