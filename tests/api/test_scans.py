from concurrent.futures import ThreadPoolExecutor

import pytest

from tests.api.conftest import (
    ACME_ADMIN,
    ACME_VIEWER,
    GLOBEX_ADMIN,
    all_findings,
    gcp_snapshot,
    start_and_wait,
    upload_snapshot,
    wait_for_scan,
)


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
    passed = scan["counts"]["PASS"]
    failed = scan["counts"]["FAIL"]
    expected = round(100 * passed / (passed + failed) + 1e-9, 1)
    assert scan["score"] == expected


def test_empty_duplicate_unknown_account_ids_are_422(api):
    assert api.post("/api/scans", headers=ACME_ADMIN, json={"account_ids": []}).status_code == 422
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
    first = api.post("/api/scans", headers=ACME_ADMIN, json={"account_ids": ["445566778899"]})
    assert first.status_code == 202
    second = api.post("/api/scans", headers=ACME_ADMIN, json={"account_ids": ["445566778899"]})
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


def test_delete_of_a_running_scan_is_409_and_works_once_it_finishes(api):
    # The 445566778899 account has 800 ms of simulated latency, so the scan is still RUNNING here.
    started = api.post("/api/scans", headers=ACME_ADMIN, json={"account_ids": ["445566778899"]})
    scan_id = started.json()["id"]
    assert api.delete(f"/api/scans/{scan_id}", headers=ACME_ADMIN).status_code == 409
    wait_for_scan(api, scan_id, ACME_ADMIN)
    assert api.delete(f"/api/scans/{scan_id}", headers=ACME_ADMIN).status_code == 204
    assert api.get(f"/api/scans/{scan_id}", headers=ACME_ADMIN).status_code == 404
    assert api.delete(f"/api/scans/{scan_id}", headers=ACME_ADMIN).status_code == 404


def test_scan_without_a_body_scans_every_account_of_the_org(api):
    started = api.post("/api/scans", headers=ACME_ADMIN)
    assert started.status_code == 202
    scan = wait_for_scan(api, started.json()["id"], ACME_ADMIN)
    assert set(scan["account_ids"]) == {
        "445566778899",
        "998877665544",
        "3d7c1b2e-9a40-4f18-8c2d-7e6f5a4b3c21",
        "acme-gcp-platform",
    }
    assert set(scan["account_scores"]) == set(scan["account_ids"])


def test_scan_of_a_subset_only_contains_those_accounts(api):
    scan = start_and_wait(api, ACME_ADMIN, {"account_ids": ["acme-gcp-platform"]})
    assert scan["account_ids"] == ["acme-gcp-platform"]
    findings = all_findings(api, ACME_ADMIN, scan["id"])
    assert findings
    assert {f["account_id"] for f in findings} == {"acme-gcp-platform"}
    assert {f["provider"] for f in findings} == {"gcp"}


def test_running_scan_has_no_findings_yet_and_a_null_score(api):
    started = api.post("/api/scans", headers=ACME_ADMIN, json={"account_ids": ["998877665544"]})
    body = started.json()
    assert body["status"] == "RUNNING"
    assert body["finished_at"] is None
    assert body["score"] is None
    wait_for_scan(api, body["id"], ACME_ADMIN)


def test_account_score_of_a_cannot_scan_only_account_is_null(api):
    snapshot = gcp_snapshot("g-broken", [{"name": "fw-broken", "disabled": "maybe"}])
    scan = start_and_wait(api, ACME_ADMIN, {"upload_id": upload_snapshot(api, snapshot)})
    assert scan["counts"]["CANNOT_SCAN"] >= 1
    assert scan["counts"]["PASS"] == 0 and scan["counts"]["FAIL"] == 0
    assert scan["score"] is None
    assert scan["account_scores"] == {"g-broken": None}


@pytest.mark.parametrize(
    "payload",
    [
        {"account_ids": "445566778899"},
        {"account_ids": [1, 2]},
        {"upload_id": 5},
        {"account_ids": None, "upload_id": []},
    ],
)
def test_malformed_scan_requests_are_422(api, payload):
    assert api.post("/api/scans", headers=ACME_ADMIN, json=payload).status_code == 422


def test_unknown_upload_id_is_422(api):
    response = api.post("/api/scans", headers=ACME_ADMIN, json={"upload_id": "upl_nope"})
    assert response.status_code == 422


def test_unknown_scan_id_is_404_everywhere(api):
    for path in ("/api/scans/scn_missing", "/api/scans/scn_missing/findings"):
        assert api.get(path, headers=ACME_ADMIN).status_code == 404, path
    assert api.delete("/api/scans/scn_missing", headers=ACME_ADMIN).status_code == 404


def test_scan_list_pages_are_stable_and_newest_first(api):
    ids = [
        start_and_wait(api, ACME_ADMIN, {"account_ids": ["acme-gcp-platform"]})["id"]
        for _ in range(3)
    ]
    walked: list[str] = []
    for page in (1, 2, 3):
        body = api.get(f"/api/scans?page={page}&page_size=1", headers=ACME_ADMIN).json()
        assert body["page"] == page and body["page_size"] == 1
        assert len(body["items"]) == 1
        walked.append(body["items"][0]["id"])
    assert walked == list(reversed(ids))
    beyond = api.get("/api/scans?page=9999&page_size=20", headers=ACME_ADMIN).json()
    assert beyond["items"] == []
    assert beyond["total"] >= 3


def test_scans_of_two_tenants_can_run_at_the_same_time(api):
    with ThreadPoolExecutor(max_workers=2) as pool:
        acme_future = pool.submit(api.post, "/api/scans", headers=ACME_ADMIN, json={})
        globex_future = pool.submit(api.post, "/api/scans", headers=GLOBEX_ADMIN, json={})
        acme_start, globex_start = acme_future.result(), globex_future.result()
    assert acme_start.status_code == globex_start.status_code == 202
    acme = wait_for_scan(api, acme_start.json()["id"], ACME_ADMIN)
    globex = wait_for_scan(api, globex_start.json()["id"], GLOBEX_ADMIN)
    assert acme["status"] == globex["status"] == "COMPLETED"
    assert {f["account_id"] for f in all_findings(api, ACME_ADMIN, acme["id"])} == set(
        acme["account_ids"]
    )
    assert {f["account_id"] for f in all_findings(api, GLOBEX_ADMIN, globex["id"])} == set(
        globex["account_ids"]
    )
    assert set(acme["account_ids"]).isdisjoint(globex["account_ids"])
