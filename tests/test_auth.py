from app.devtools import Actor
from tests.conftest import PW


def test_register_login_me_logout(app):
    a = Actor(app, "zara", PW)
    r = a.register()
    assert r.status_code == 201 and r.json()["role"] == "user"
    r = a.login()
    assert r.status_code == 200 and r.json()["csrf_token"]
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert a.get("/api/auth/me").json()["user"]["username"] == "zara"
    assert a.post("/api/auth/logout").status_code == 200
    assert a.get("/api/auth/me").status_code == 401


def test_weak_passwords_rejected(app):
    for pw in ("short1!A", "alllowercase1!", "NoDigits!!xx", "zaraZara#2026"):
        r = Actor(app, "zara", pw).register()
        assert r.status_code == 400, pw


def test_duplicate_username(app):
    Actor(app, "zara", PW).register()
    assert Actor(app, "ZARA", PW).register().status_code == 409


def test_role_cannot_be_self_assigned(app):
    a = Actor(app, "zara", PW)
    r = a.client.post("/api/auth/register", json={"username": "zara", "email": "z@example.com",
                                                  "password": PW, "role": "admin"})
    assert r.json()["role"] == "user"


def test_generic_login_error_and_lockout(app, ctx):
    Actor(app, "zara", PW).register()
    bad = Actor(app, "zara", "Wrong#Pass2026!")
    unknown = Actor(app, "nobody", "Wrong#Pass2026!")
    assert bad.login().json()["detail"] == unknown.login().json()["detail"]
    for _ in range(ctx.settings.login_max_failures - 1):
        assert bad.login().status_code == 401
    r = Actor(app, "zara", PW).login()  # correct password but account now locked
    assert r.status_code == 423


def test_admin_unlock(app, users):
    bad = Actor(app, "bob", "Wrong#Pass2026!")
    for _ in range(5):
        bad.login()
    assert Actor(app, "bob", PW).login().status_code == 423
    bob_id = next(u["id"] for u in users["admin"].get("/api/admin/users").json() if u["username"] == "bob")
    assert users["admin"].post(f"/api/admin/users/{bob_id}/unlock").status_code == 200
    assert Actor(app, "bob", PW).login().status_code == 200


def test_csrf_required_for_state_change(users):
    bob = users["bob"]
    assert bob.client.post("/api/auth/logout").status_code == 403
    assert bob.client.post("/api/auth/logout", headers={"X-CSRF-Token": "forged"}).status_code == 403
    assert bob.post("/api/auth/logout").status_code == 200


def test_change_password_revokes_other_sessions(app, users):
    laptop = users["bob"]
    phone = Actor(app, "bob", PW)
    phone.login()
    r = laptop.post("/api/auth/change-password", json={"current_password": PW, "new_password": "Brand#New2026pw"})
    assert r.status_code == 200 and r.json()["other_sessions_revoked"] == 1
    assert phone.get("/api/auth/me").status_code == 401
    assert laptop.get("/api/auth/me").status_code == 200
    assert Actor(app, "bob", "Brand#New2026pw").login().status_code == 200


def test_logout_all(app, users):
    other = Actor(app, "bob", PW)
    other.login()
    assert users["bob"].post("/api/auth/logout-all").status_code == 200
    assert other.get("/api/auth/me").status_code == 401


def test_admin_reset_password_forces_change(app, users):
    admin = users["admin"]
    bob_id = next(u["id"] for u in admin.get("/api/admin/users").json() if u["username"] == "bob")
    temp = admin.post(f"/api/admin/users/{bob_id}/reset-password").json()["temporary_password"]
    assert users["bob"].get("/api/auth/me").status_code == 401  # old session revoked
    bob = Actor(app, "bob", temp)
    assert bob.login().json()["user"]["must_change_password"] is True
    assert bob.get("/api/documents").status_code == 403  # blocked until changed
    assert bob.post("/api/auth/change-password",
                    json={"current_password": temp, "new_password": "Fresh#Pass2026x"}).status_code == 200
    assert bob.get("/api/documents").status_code == 200


def test_deactivation_kills_session(users):
    admin, mallory = users["admin"], users["mallory"]
    mid = next(u["id"] for u in admin.get("/api/admin/users").json() if u["username"] == "mallory")
    admin.patch(f"/api/admin/users/{mid}", json={"is_active": False})
    assert mallory.get("/api/documents").status_code == 401
    assert mallory.login().status_code == 401


def test_admin_cannot_demote_self(users):
    admin = users["admin"]
    me = admin.get("/api/auth/me").json()["user"]["id"]
    assert admin.patch(f"/api/admin/users/{me}", json={"role": "user"}).status_code == 400


def test_security_headers(app):
    r = Actor(app, "x", PW).get("/")
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"
