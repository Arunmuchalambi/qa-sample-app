import pytest

from tests.api.conftest import ACME_ADMIN, ACME_VIEWER, start_and_wait, wait_for_scan


def test_checks_and_accounts_are_tenant_scoped(api):
    checks = api.get("/api/checks", headers=ACME_ADMIN)
    assert checks.status_code == 200
    ids = [c["id"] for c in checks.json()]
    assert ids == [
        "AWS-S3-01",
        "AWS-EC2-01",
        "AWS-IAM-01",
        "AZ-NSG-01",
        "GCP-GCS-01",
        "GCP-GCS-02",
        "GCP-VPC-01",
    ]
    accounts = api.get("/api/accounts", headers=ACME_VIEWER).json()
    assert {a["account_id"] for a in accounts} == {
        "445566778899",
        "998877665544",
        "3d7c1b2e-9a40-4f18-8c2d-7e6f5a4b3c21",
        "acme-gcp-platform",
    }


def test_scan_lifecycle_counts_and_score(api):
    started = api.post("/api/scans", headers=ACME_ADMIN, json={})
    assert started.status_code == 202
    assert started.json()["status"] == "RUNNING"
    scan = wait_for_scan(api, started.json()["id"], ACME_ADMIN)
    assert scan["status"] == "COMPLETED"
    assert scan["counts"]["CANNOT_SCAN"] == 2
    assert scan["score"] is not None
    # Score ignores CANNOT_SCAN: round(100 * PASS / (PASS+FAIL), 1)
    passed = scan["counts"]["PASS"]
    failed = scan["counts"]["FAIL"]
    expected = round(100 * passed / (passed + failed) + 1e-9, 1)
    assert scan["score"] == expected


def test_empty_duplicate_unknown_account_ids_are_422(api):
    assert (
        api.post("/api/scans", headers=ACME_ADMIN, json={"account_ids": []}).status_code
        == 422
    )
    assert (
        api.post(
            "/api/scans",
            headers=ACME_ADMIN,
            json={"account_ids": ["445566778899", "445566778899"]},
        ).status_code
        == 422
    )
    assert (
        api.post(
            "/api/scans", headers=ACME_ADMIN, json={"account_ids": ["does-not-exist"]}
        ).status_code
        == 422
    )


@pytest.mark.xfail(strict=True, reason="BUG-08: second scan of a RUNNING account returns 202")
def test_overlapping_scan_of_running_account_is_409(api):
    first = api.post(
        "/api/scans", headers=ACME_ADMIN, json={"account_ids": ["445566778899"]}
    )
    assert first.status_code == 202
    second = api.post(
        "/api/scans", headers=ACME_ADMIN, json={"account_ids": ["445566778899"]}
    )
    assert second.status_code == 409
    wait_for_scan(api, first.json()["id"], ACME_ADMIN)


def test_scans_are_newest_first_and_page_bounds(api):
    first = start_and_wait(api, ACME_ADMIN, {"account_ids": ["acme-gcp-platform"]})
    second = start_and_wait(api, ACME_ADMIN, {"account_ids": ["acme-gcp-platform"]})
    page = api.get("/api/scans?page=1&page_size=2", headers=ACME_ADMIN)
    assert page.status_code == 200
    ids = [item["id"] for item in page.json()["items"]]
    assert ids[0] == second["id"]
    assert first["id"] in ids or page.json()["total"] >= 2
    assert api.get("/api/scans?page_size=0", headers=ACME_ADMIN).status_code == 422
    assert api.get("/api/scans?page_size=101", headers=ACME_ADMIN).status_code == 422


def test_delete_running_scan_is_409_or_completes_then_deletes(api):
    started = api.post(
        "/api/scans", headers=ACME_ADMIN, json={"account_ids": ["445566778899"]}
    )
    scan_id = started.json()["id"]
    deleted = api.delete(f"/api/scans/{scan_id}", headers=ACME_ADMIN)
    if deleted.status_code == 409:
        wait_for_scan(api, scan_id, ACME_ADMIN)
        assert api.delete(f"/api/scans/{scan_id}", headers=ACME_ADMIN).status_code == 204
    else:
        # If the worker finished before DELETE arrived, 204 is acceptable.
        assert deleted.status_code == 204
