import pytest

from tests.api.conftest import (
    ACME_ADMIN,
    ACME_VIEWER,
    GLOBEX_ADMIN,
    firewall_rule,
    gcp_snapshot,
    start_and_wait,
    upload_snapshot,
)


def test_viewer_cannot_mutate(api):
    assert api.post("/api/scans", headers=ACME_VIEWER, json={}).status_code == 403
    assert (
        api.post(
            "/api/uploads/presign",
            headers=ACME_VIEWER,
            json={"filename": "x.json", "content_type": "application/json"},
        ).status_code
        == 403
    )


@pytest.mark.xfail(strict=True, reason="BUG-05: viewer DELETE /api/scans/{id} returns 204")
def test_viewer_cannot_delete_scan(api):
    scan = start_and_wait(api, ACME_ADMIN, {"account_ids": ["445566778899"]})
    deleted = api.delete(f"/api/scans/{scan['id']}", headers=ACME_VIEWER)
    assert deleted.status_code == 403
    still = api.get(f"/api/scans/{scan['id']}", headers=ACME_ADMIN)
    assert still.status_code == 200


def test_cross_tenant_scan_and_findings_are_404(api):
    scan = start_and_wait(api, ACME_ADMIN, {"account_ids": ["998877665544"]})
    assert api.get(f"/api/scans/{scan['id']}", headers=GLOBEX_ADMIN).status_code == 404
    assert api.get(f"/api/scans/{scan['id']}/findings", headers=GLOBEX_ADMIN).status_code == 404
    assert api.delete(f"/api/scans/{scan['id']}", headers=GLOBEX_ADMIN).status_code == 404


@pytest.mark.xfail(strict=True, reason="BUG-04: CSV export uses scan id without org check")
def test_cross_tenant_csv_is_404(api):
    scan = start_and_wait(api, ACME_ADMIN, {"account_ids": ["998877665544"]})
    response = api.get(f"/api/scans/{scan['id']}/findings.csv", headers=GLOBEX_ADMIN)
    assert response.status_code == 404


def test_foreign_account_id_is_422(api):
    response = api.post("/api/scans", headers=ACME_ADMIN, json={"account_ids": ["102030405060"]})
    assert response.status_code == 422


def test_viewer_can_read_everything_in_their_org(api):
    scan = start_and_wait(api, ACME_ADMIN, {"account_ids": ["acme-gcp-platform"]})
    for path in (
        "/api/checks",
        "/api/accounts",
        "/api/scans",
        f"/api/scans/{scan['id']}",
        f"/api/scans/{scan['id']}/findings",
        f"/api/scans/{scan['id']}/findings.csv",
    ):
        assert api.get(path, headers=ACME_VIEWER).status_code == 200, path


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/checks"),
        ("GET", "/api/accounts"),
        ("GET", "/api/scans"),
        ("GET", "/api/scans/scn_x"),
        ("GET", "/api/scans/scn_x/findings"),
        ("GET", "/api/scans/scn_x/findings.csv"),
        ("POST", "/api/scans"),
        ("DELETE", "/api/scans/scn_x"),
        ("POST", "/api/uploads/presign"),
        ("PUT", "/api/uploads/upl_x/content?sig=a&exp=9999999999"),
    ],
)
def test_every_protected_endpoint_rejects_anonymous_callers(api, method, path):
    response = api.request(method, path, json={})
    assert response.status_code == 401, response.text


def _presign(api, headers, filename="s.json"):
    response = api.post(
        "/api/uploads/presign",
        headers=headers,
        json={"filename": filename, "content_type": "application/json"},
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_viewer_cannot_put_upload_content_even_with_a_valid_signature(api):
    presigned = _presign(api, ACME_ADMIN)
    response = api.put(presigned["upload_url"], headers=ACME_VIEWER, content=b"{}")
    assert response.status_code == 403


def test_other_tenant_cannot_put_to_an_upload_it_does_not_own(api):
    presigned = _presign(api, ACME_ADMIN)
    response = api.put(presigned["upload_url"], headers=GLOBEX_ADMIN, content=b"{}")
    assert response.status_code == 404


def test_scan_cannot_be_started_from_another_tenants_upload(api):
    snapshot = gcp_snapshot("g-private", [firewall_rule("fw-a", ["22"])])
    upload_id = upload_snapshot(api, snapshot, ACME_ADMIN)
    response = api.post("/api/scans", headers=GLOBEX_ADMIN, json={"upload_id": upload_id})
    assert response.status_code == 422


def test_scan_cannot_be_started_from_an_upload_that_was_never_filled(api):
    presigned = _presign(api, ACME_ADMIN)
    response = api.post(
        "/api/scans", headers=ACME_ADMIN, json={"upload_id": presigned["upload_id"]}
    )
    assert response.status_code == 422


def test_each_tenant_only_lists_its_own_scans(api):
    acme = start_and_wait(api, ACME_ADMIN, {"account_ids": ["acme-gcp-platform"]})
    globex = start_and_wait(api, GLOBEX_ADMIN)
    acme_ids = {
        s["id"] for s in api.get("/api/scans?page_size=100", headers=ACME_ADMIN).json()["items"]
    }
    globex_ids = {
        s["id"] for s in api.get("/api/scans?page_size=100", headers=GLOBEX_ADMIN).json()["items"]
    }
    assert acme["id"] in acme_ids and acme["id"] not in globex_ids
    assert globex["id"] in globex_ids and globex["id"] not in acme_ids
