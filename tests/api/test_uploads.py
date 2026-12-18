import json
import time
from urllib.parse import parse_qs, urlparse

import pytest

from tests.api.conftest import (
    ACME_ADMIN,
    all_findings,
    firewall_rule,
    gcp_snapshot,
    start_and_wait,
    upload_snapshot,
)


@pytest.mark.parametrize(
    "filename",
    ["../escape.json", "/tmp/x.json", "foo/bar.json", "a\\b.json", "", "   "],
)
@pytest.mark.xfail(strict=True, reason="BUG-09: presign accepts path-traversal filenames")
def test_presign_rejects_unsafe_filenames(api, filename):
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
    bad_json = api.put(presign.json()["upload_url"], headers=ACME_ADMIN, content=b"not-json")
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


def _presign(api, filename="snap.json"):
    response = api.post(
        "/api/uploads/presign",
        headers=ACME_ADMIN,
        json={"filename": filename, "content_type": "application/json"},
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_presign_returns_a_short_lived_signed_url(api):
    body = _presign(api)
    assert body["upload_id"].startswith("upl_")
    assert body["max_bytes"] == 5 * 1024 * 1024
    query = parse_qs(urlparse(body["upload_url"]).query)
    assert {"sig", "exp"} <= set(query)
    lifetime = int(query["exp"][0]) - time.time()
    assert 0 < lifetime <= 900


def test_presign_requires_a_filename_and_defaults_to_json(api):
    assert api.post("/api/uploads/presign", headers=ACME_ADMIN, json={}).status_code == 422
    only_name = api.post("/api/uploads/presign", headers=ACME_ADMIN, json={"filename": "x.json"})
    assert only_name.status_code == 201


def test_expired_signature_is_403(api):
    body = _presign(api)
    expired = f"/api/uploads/{body['upload_id']}/content?sig=abc&exp=1"
    response = api.put(expired, headers=ACME_ADMIN, content=b"{}")
    assert response.status_code == 403
    assert "expired" in response.json()["detail"].lower()


def test_signature_cannot_be_reused_with_a_later_expiry(api):
    body = _presign(api)
    query = parse_qs(urlparse(body["upload_url"]).query)
    later = int(query["exp"][0]) + 3600
    url = f"/api/uploads/{body['upload_id']}/content?sig={query['sig'][0]}&exp={later}"
    assert api.put(url, headers=ACME_ADMIN, content=b"{}").status_code == 403


def test_signature_is_bound_to_its_upload_id(api):
    first = _presign(api)
    second = _presign(api)
    sig = parse_qs(urlparse(first["upload_url"]).query)["sig"][0]
    exp = parse_qs(urlparse(first["upload_url"]).query)["exp"][0]
    url = f"/api/uploads/{second['upload_id']}/content?sig={sig}&exp={exp}"
    assert api.put(url, headers=ACME_ADMIN, content=b"{}").status_code == 403


def test_unknown_upload_id_is_404(api):
    url = "/api/uploads/upl_000000000000/content?sig=abc&exp=9999999999"
    assert api.put(url, headers=ACME_ADMIN, content=b"{}").status_code == 404


def test_payload_of_exactly_max_bytes_is_accepted(api):
    body = _presign(api)
    limit = body["max_bytes"]
    prefix, suffix = b'{"x":"', b'"}'
    payload = prefix + b"a" * (limit - len(prefix) - len(suffix)) + suffix
    assert len(payload) == limit
    response = api.put(body["upload_url"], headers=ACME_ADMIN, content=payload)
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "READY"


def test_uploaded_snapshot_is_what_gets_scanned(api):
    snapshot = gcp_snapshot(
        "g-upload", [firewall_rule("fw-ssh", ["22"]), firewall_rule("fw-web", ["443"])]
    )
    upload_id = upload_snapshot(api, snapshot)
    scan = start_and_wait(api, ACME_ADMIN, {"upload_id": upload_id})
    assert scan["account_ids"] == ["g-upload"]
    found = {
        f["resource_id"]: f["status"]
        for f in all_findings(api, ACME_ADMIN, scan["id"])
        if f["check_id"] == "GCP-VPC-01"
    }
    assert found == {"fw-ssh": "FAIL", "fw-web": "PASS"}


def test_scan_of_an_uploaded_snapshot_rejects_accounts_outside_it(api):
    upload_id = upload_snapshot(api, gcp_snapshot("g-only", [firewall_rule("fw", ["443"])]))
    response = api.post(
        "/api/scans",
        headers=ACME_ADMIN,
        json={"upload_id": upload_id, "account_ids": ["445566778899"]},
    )
    assert response.status_code == 422
