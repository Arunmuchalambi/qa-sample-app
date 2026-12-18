import pytest

from tests.api.conftest import (
    ACME_ADMIN,
    ACME_VIEWER,
    GLOBEX_ADMIN,
    start_and_wait,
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
    assert (
        api.get(f"/api/scans/{scan['id']}/findings", headers=GLOBEX_ADMIN).status_code
        == 404
    )
    assert api.delete(f"/api/scans/{scan['id']}", headers=GLOBEX_ADMIN).status_code == 404


@pytest.mark.xfail(strict=True, reason="BUG-04: CSV export uses scan id without org check")
def test_cross_tenant_csv_is_404(api):
    scan = start_and_wait(api, ACME_ADMIN, {"account_ids": ["998877665544"]})
    response = api.get(f"/api/scans/{scan['id']}/findings.csv", headers=GLOBEX_ADMIN)
    assert response.status_code == 404


def test_foreign_account_id_is_422(api):
    response = api.post(
        "/api/scans", headers=ACME_ADMIN, json={"account_ids": ["102030405060"]}
    )
    assert response.status_code == 422
