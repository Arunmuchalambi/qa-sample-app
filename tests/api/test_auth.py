import time

from tests.api.conftest import ACME_ADMIN, USERS, totp_now


def test_health_is_public(api):
    response = api.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_missing_credentials_are_401(api):
    assert api.get("/api/scans").status_code == 401
    assert api.get("/api/checks").status_code == 401
    assert api.get("/api/accounts").status_code == 401


def test_invalid_api_key_is_401(api):
    response = api.get("/api/auth/me", headers={"X-API-Key": "not-a-real-key"})
    assert response.status_code == 401


def test_api_key_me_returns_tenant(api):
    response = api.get("/api/auth/me", headers=ACME_ADMIN)
    assert response.status_code == 200
    body = response.json()
    assert body["org_id"] == "org_acme"
    assert body["role"] == "admin"
    assert body["email"] == "alice@acme.example"


def test_login_rejects_bad_password(api):
    response = api.post(
        "/api/auth/login",
        json={"email": "alice@acme.example", "password": "wrong"},
    )
    assert response.status_code == 401


def test_password_mfa_issues_single_use_bearer(api):
    user = USERS["alice"]
    login = api.post(
        "/api/auth/login", json={"email": user["email"], "password": user["password"]}
    )
    assert login.status_code == 200
    challenge = login.json()["challenge_token"]
    code = totp_now(user["totp"])

    first = api.post("/api/auth/mfa", json={"challenge_token": challenge, "code": code})
    assert first.status_code == 200
    token = first.json()["access_token"]
    me = api.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["org_id"] == "org_acme"

    replay = api.post("/api/auth/mfa", json={"challenge_token": challenge, "code": code})
    assert replay.status_code == 401


def test_bad_mfa_code_is_401(api):
    user = USERS["bob"]
    login = api.post(
        "/api/auth/login", json={"email": user["email"], "password": user["password"]}
    )
    challenge = login.json()["challenge_token"]
    response = api.post(
        "/api/auth/mfa", json={"challenge_token": challenge, "code": "000000"}
    )
    assert response.status_code == 401


def test_mfa_rate_limit_returns_429(api):
    # Use a dedicated login so the 5-fail window is isolated to this user for the minute.
    email = "dan@globex.example"
    login = api.post(
        "/api/auth/login",
        json={"email": email, "password": "GlobexViewer!2026"},
    )
    challenge = login.json()["challenge_token"]
    statuses = []
    for _ in range(6):
        statuses.append(
            api.post(
                "/api/auth/mfa", json={"challenge_token": challenge, "code": "111111"}
            ).status_code
        )
        time.sleep(0.05)
    assert statuses[:5] == [401, 401, 401, 401, 401]
    assert statuses[5] == 429
