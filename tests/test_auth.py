"""Two-step sign-in (ADR-003): password, then authenticator code; sessions, refresh, sign-out, forced password change."""
from datetime import timedelta

import pyotp
from sqlalchemy import text

from app.core.permissions import Permission

from tests.conftest import CSRF, PASSWORD, add_staff, allow_code_again, sign_in

LOGIN, TOTP = "/api/v1/auth/login", "/api/v1/auth/totp"


def _challenge(client, email, password=PASSWORD):
    return client.post(LOGIN, json={"email": email, "password": password})


def _events(engine, action):
    with engine.connect() as connection:
        return connection.execute(text("SELECT detail FROM audit_event WHERE action = :a ORDER BY id"),
                                  {"a": action}).scalars().all()


def test_a_correct_password_gives_a_challenge_never_a_session(client, admin):
    response = _challenge(client, admin.email)
    data = response.json()["data"]
    assert response.status_code == 200
    assert data["step"] == "totp" and data["enrollment"] is None and data["expiresIn"] == 300
    assert "accessToken" not in data and "cms_rt" not in response.cookies


def test_wrong_password_and_unknown_email_get_the_same_answer(client, admin):
    wrong = _challenge(client, admin.email, "not the password at all")
    unknown = _challenge(client, "nobody@vividnexus.example")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json()["message"] == unknown.json()["message"] == "Email or password is incorrect."


def test_the_right_code_signs_in_with_an_httponly_refresh_cookie(client, owner_engine, admin):
    allow_code_again(owner_engine, admin)
    challenge = _challenge(client, admin.email).json()["data"]["challenge"]
    response = client.post(TOTP, json={"challenge": challenge, "code": pyotp.TOTP(admin.secret).now()})
    assert response.status_code == 200
    user = response.json()["data"]["user"]
    assert user["role"] == "super_admin" and user["roleLabel"] == "Super Admin"
    assert user["permissions"] == sorted(str(key) for key in Permission)
    cookie = response.headers["set-cookie"]
    assert "cms_rt=" in cookie and "HttpOnly" in cookie and "SameSite=strict" in cookie
    assert "Path=/api/v1/auth" in cookie


def test_a_wrong_code_is_refused_and_counted(client, owner_engine, admin):
    challenge = _challenge(client, admin.email).json()["data"]["challenge"]
    response = client.post(TOTP, json={"challenge": challenge, "code": "000000"})
    assert response.status_code == 401
    assert "6-digit code" in response.json()["message"]
    assert _events(owner_engine, "sign_in_failed")[-1]["reason"] == "wrong_code"


def test_a_code_cannot_be_used_twice(client, owner_engine, admin):
    allow_code_again(owner_engine, admin)
    code = pyotp.TOTP(admin.secret).now()
    first = client.post(TOTP, json={"challenge": _challenge(client, admin.email).json()["data"]["challenge"],
                                    "code": code})
    second = client.post(TOTP, json={"challenge": _challenge(client, admin.email).json()["data"]["challenge"],
                                     "code": code})
    assert first.status_code == 200 and second.status_code == 401


def test_a_challenge_is_single_use(client, owner_engine, admin):
    allow_code_again(owner_engine, admin)
    challenge = _challenge(client, admin.email).json()["data"]["challenge"]
    assert client.post(TOTP, json={"challenge": challenge, "code": pyotp.TOTP(admin.secret).now()}).status_code == 200
    allow_code_again(owner_engine, admin)
    again = client.post(TOTP, json={"challenge": challenge, "code": pyotp.TOTP(admin.secret).now()})
    assert again.status_code == 401 and again.json()["message"] == "Your sign-in took too long. Start again."


def test_an_expired_challenge_is_refused(client, owner_engine, admin):
    challenge = _challenge(client, admin.email).json()["data"]["challenge"]
    with owner_engine.begin() as connection:
        connection.execute(text("UPDATE sign_in_challenge SET expires_at = now() - interval '1 second'"))
    response = client.post(TOTP, json={"challenge": challenge, "code": pyotp.TOTP(admin.secret).now()})
    assert response.status_code == 401 and "too long" in response.json()["message"]


def test_five_wrong_codes_burn_the_challenge_and_lock_the_account(client, owner_engine, admin):
    challenge = _challenge(client, admin.email).json()["data"]["challenge"]
    for _ in range(5):
        assert client.post(TOTP, json={"challenge": challenge, "code": "000000"}).status_code == 401
    burned = client.post(TOTP, json={"challenge": challenge, "code": pyotp.TOTP(admin.secret).now()})
    assert "too long" in burned.json()["message"]
    assert _events(owner_engine, "account_locked")
    # Locked: even the right password is refused for now, with the usual answer.
    assert _challenge(client, admin.email).status_code == 401


def test_first_sign_in_enrolls_the_authenticator(client, owner_engine):
    newcomer = add_staff(owner_engine, "new@vividnexus.example", totp=False)
    data = _challenge(client, newcomer.email).json()["data"]
    assert data["step"] == "enroll"
    secret = data["enrollment"]["secret"]
    assert data["enrollment"]["otpauthUri"].startswith("otpauth://totp/VividNexus%20CMS:new%40vividnexus.example")
    assert client.post(TOTP, json={"challenge": data["challenge"], "code": "000000"}).status_code == 401
    response = client.post(TOTP, json={"challenge": data["challenge"], "code": pyotp.TOTP(secret).now()})
    assert response.status_code == 200 and response.json()["data"]["user"]["totpEnabled"] is True
    assert _events(owner_engine, "totp_enrolled")
    with owner_engine.connect() as connection:
        stored = connection.execute(text("SELECT totp_secret_encrypted FROM staff_user WHERE id = :id"),
                                    {"id": newcomer.id}).scalar_one()
    assert secret not in stored                      # encrypted at rest


def test_inactive_staff_cannot_sign_in(client, owner_engine):
    gone = add_staff(owner_engine, "gone@vividnexus.example", active=False)
    assert _challenge(client, gone.email).status_code == 401


def test_a_temporary_password_allows_only_me_and_change_password(client, owner_engine):
    fresh = add_staff(owner_engine, "fresh@vividnexus.example", must_change=True)
    headers = {"Authorization": f"Bearer {sign_in(client, owner_engine, fresh)}"}
    assert client.get("/api/v1/customers", headers=headers).status_code == 403
    assert client.get("/api/v1/auth/me", headers=headers).json()["data"]["mustChangePassword"] is True
    changed = client.post("/api/v1/auth/change-password", headers=headers,
                          json={"currentPassword": PASSWORD, "newPassword": "a much better passphrase 42"})
    assert changed.status_code == 200
    new_headers = {"Authorization": f"Bearer {changed.json()['data']['accessToken']}"}
    assert client.get("/api/v1/customers", headers=new_headers).status_code == 200
    assert client.get("/api/v1/customers", headers=headers).status_code == 401      # old token ended


def test_refresh_rotates_and_a_reused_token_ends_the_sign_in(client, owner_engine, admin, settings):
    sign_in(client, owner_engine, admin)
    old = client.cookies.get("cms_rt")
    first = client.post("/api/v1/auth/refresh", headers=CSRF)
    assert first.status_code == 200 and client.cookies.get("cms_rt") != old
    with owner_engine.begin() as connection:     # past the grace period for a just-rotated token
        connection.execute(text("UPDATE auth_session SET rotated_at = rotated_at - :gap WHERE rotated_at IS NOT NULL"),
                           {"gap": timedelta(seconds=settings.refresh_grace_seconds + 5)})
    newest = client.cookies.get("cms_rt")
    client.cookies.set("cms_rt", old, path="/api/v1/auth")
    assert client.post("/api/v1/auth/refresh", headers=CSRF).status_code == 401
    client.cookies.set("cms_rt", newest, path="/api/v1/auth")
    assert client.post("/api/v1/auth/refresh", headers=CSRF).status_code == 401      # whole family revoked
    assert _events(owner_engine, "session_reuse_detected")


def test_refresh_and_logout_need_the_csrf_header_and_origin(client, owner_engine, admin):
    sign_in(client, owner_engine, admin)
    assert client.post("/api/v1/auth/refresh").status_code == 403
    assert client.post("/api/v1/auth/refresh", headers={**CSRF, "Origin": "https://evil.example"}).status_code == 403
    assert client.post("/api/v1/auth/logout").status_code == 403


def test_logout_ends_the_session(client, owner_engine, admin):
    token = sign_in(client, owner_engine, admin)
    assert client.post("/api/v1/auth/logout", headers=CSRF).status_code == 200
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401
