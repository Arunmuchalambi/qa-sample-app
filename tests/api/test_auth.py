import time

import pytest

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
    login = api.post("/api/auth/login", json={"email": user["email"], "password": user["password"]})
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
    login = api.post("/api/auth/login", json={"email": user["email"], "password": user["password"]})
    challenge = login.json()["challenge_token"]
    response = api.post("/api/auth/mfa", json={"challenge_token": challenge, "code": "000000"})
    assert response.status_code == 401


DAN = {"email": "dan@globex.example", "password": "GlobexViewer!2026", "totp": "JBSWY3DPEHPK3PXS"}


def _challenge(api, user):
    login = api.post("/api/auth/login", json={"email": user["email"], "password": user["password"]})
    assert login.status_code == 200, login.text
    return login.json()["challenge_token"]


def _clear_failed_mfa_history(api, user):
    """A correct code resets the counter; while locked it gets 429 and is not counted."""
    deadline = time.time() + 70
    while time.time() < deadline:
        response = api.post(
            "/api/auth/mfa",
            json={"challenge_token": _challenge(api, user), "code": totp_now(user["totp"])},
        )
        if response.status_code == 200:
            return
        assert response.status_code == 429, response.text
        time.sleep(3)
    raise AssertionError("MFA lock did not expire within 70s")


def test_mfa_locks_after_five_wrong_codes_and_refuses_even_a_correct_one(api):
    _clear_failed_mfa_history(api, DAN)
    challenge = _challenge(api, DAN)
    wrong = [
        api.post("/api/auth/mfa", json={"challenge_token": challenge, "code": "111111"}).status_code
        for _ in range(6)
    ]
    assert wrong == [401, 401, 401, 401, 401, 429]
    correct = api.post(
        "/api/auth/mfa",
        json={"challenge_token": _challenge(api, DAN), "code": totp_now(DAN["totp"])},
    )
    assert correct.status_code == 429


def test_login_does_not_reveal_whether_the_email_exists(api):
    unknown = api.post(
        "/api/auth/login", json={"email": "nobody@acme.example", "password": "whatever"}
    )
    wrong_password = api.post(
        "/api/auth/login", json={"email": "alice@acme.example", "password": "whatever"}
    )
    assert unknown.status_code == wrong_password.status_code == 401
    assert unknown.json() == wrong_password.json()


@pytest.mark.parametrize(
    "authorization",
    ["Bearer not-a-token", "Bearer a.b.c", "Basic YWxpY2U6cGFzcw==", "token-without-scheme"],
)
def test_malformed_bearer_headers_are_401(api, authorization):
    response = api.get("/api/auth/me", headers={"Authorization": authorization})
    assert response.status_code == 401


def test_tampered_bearer_token_is_401(api):
    user = USERS["alice"]
    login = api.post("/api/auth/login", json={"email": user["email"], "password": user["password"]})
    code = totp_now(user["totp"])
    token = api.post(
        "/api/auth/mfa",
        json={"challenge_token": login.json()["challenge_token"], "code": code},
    ).json()["access_token"]
    flipped = token[:-1] + ("A" if token[-1] != "A" else "B")
    assert api.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    assert (
        api.get("/api/auth/me", headers={"Authorization": f"Bearer {flipped}"}).status_code == 401
    )


def test_unknown_mfa_challenge_is_401(api):
    response = api.post(
        "/api/auth/mfa", json={"challenge_token": "chl_does_not_exist", "code": "123456"}
    )
    assert response.status_code == 401


def test_mfa_requires_both_fields(api):
    assert api.post("/api/auth/mfa", json={"code": "123456"}).status_code == 422
    assert api.post("/api/auth/login", json={"email": "alice@acme.example"}).status_code == 422


def test_viewer_bearer_token_carries_the_viewer_role(api):
    user = USERS["bob"]
    login = api.post("/api/auth/login", json={"email": user["email"], "password": user["password"]})
    token = api.post(
        "/api/auth/mfa",
        json={"challenge_token": login.json()["challenge_token"], "code": totp_now(user["totp"])},
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert api.get("/api/scans", headers=headers).status_code == 200
    assert api.post("/api/scans", headers=headers, json={}).status_code == 403
