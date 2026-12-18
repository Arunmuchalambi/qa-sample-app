import json

import pytest

from tests.api.conftest import ACME_ADMIN


@pytest.mark.parametrize(
    "filename",
    ["../escape.json", "/tmp/x.json", "foo/bar.json", "a\\b.json"],
)
@pytest.mark.xfail(strict=True, reason="BUG-09: presign accepts path-traversal filenames")
def test_presign_rejects_path_traversal(api, filename):
    response = api.post(
        "/api/uploads/presign",
        headers=ACME_ADMIN,
        json={"filename": filename, "content_type": "application/json"},
    )
    assert response.status_code == 422


def test_presign_rejects_non_json_type(api):
    response = api.post(
        "/api/uploads/presign",
        headers=ACME_ADMIN,
        json={"filename": "notes.txt", "content_type": "text/plain"},
    )
    assert response.status_code == 422


def test_upload_rejects_invalid_json_and_bad_signature(api):
    presign = api.post(
        "/api/uploads/presign",
        headers=ACME_ADMIN,
        json={"filename": "ok.json", "content_type": "application/json"},
    )
    assert presign.status_code == 201, presign.text
    upload_id = presign.json()["upload_id"]
    bad_json = api.put(
        presign.json()["upload_url"], headers=ACME_ADMIN, content=b"not-json"
    )
    assert bad_json.status_code == 400

    bad_sig = api.put(
        f"/api/uploads/{upload_id}/content?sig=deadbeef&exp=9999999999",
        headers=ACME_ADMIN,
        content=json.dumps({"ok": True}).encode(),
    )
    assert bad_sig.status_code == 403


@pytest.mark.xfail(strict=True, reason="BUG-10: upload larger than max_bytes is accepted")
def test_upload_over_max_bytes_is_413(api):
    presign = api.post(
        "/api/uploads/presign",
        headers=ACME_ADMIN,
        json={"filename": "big.json", "content_type": "application/json"},
    )
    assert presign.json()["max_bytes"] == 5 * 1024 * 1024
    payload = b'{"x":"' + b"a" * (5 * 1024 * 1024) + b'"}'
    response = api.put(presign.json()["upload_url"], headers=ACME_ADMIN, content=payload)
    assert response.status_code == 413
