import csv
import io
from collections import Counter

import pytest

from tests.api.conftest import (
    ACME_ADMIN,
    all_findings,
    firewall_rule,
    gcp_snapshot,
    start_and_wait,
    upload_snapshot,
)


def test_findings_sort_fail_then_cannot_scan_then_pass(api):
    scan = start_and_wait(api, ACME_ADMIN)
    items = api.get(f"/api/scans/{scan['id']}/findings?page_size=100", headers=ACME_ADMIN).json()[
        "items"
    ]
    status_rank = {"FAIL": 0, "CANNOT_SCAN": 1, "PASS": 2}
    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

    def sort_key(item):
        return (
            status_rank[item["status"]],
            severity_rank[item["severity"]],
            item["check_id"],
            item["resource_id"] or "",
        )

    assert items == sorted(items, key=sort_key)


@pytest.mark.xfail(strict=True, reason="BUG-06: findings total ignores filters")
def test_filtered_findings_total_matches_filter(api):
    scan = start_and_wait(api, ACME_ADMIN)
    filtered = api.get(
        f"/api/scans/{scan['id']}/findings?status=FAIL&page_size=100",
        headers=ACME_ADMIN,
    ).json()
    assert filtered["total"] == scan["counts"]["FAIL"]
    assert all(item["status"] == "FAIL" for item in filtered["items"])
    assert len(filtered["items"]) == filtered["total"]


@pytest.mark.parametrize("prefix", ["=", "+", "-", "@", "\t"])
def test_csv_export_escapes_formula_prefixes(api, prefix):
    payload = f"{prefix}CMD()"
    snapshot = {
        "snapshot_taken_at": "2026-11-01T00:00:00Z",
        "accounts": [
            {
                "provider": "gcp",
                "account_id": "g1",
                "name": "g",
                "resources": {
                    "gcs_buckets": [],
                    "firewall_rules": [
                        {
                            "name": "fw1",
                            "direction": "INGRESS",
                            "disabled": False,
                            "source_ranges": ["10.0.0.0/8"],
                            "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
                            "description": payload,
                        }
                    ],
                },
            }
        ],
    }
    upload_id = upload_snapshot(api, snapshot)
    scan = start_and_wait(api, ACME_ADMIN, {"upload_id": upload_id})
    csv_body = api.get(f"/api/scans/{scan['id']}/findings.csv", headers=ACME_ADMIN).text
    assert f"'{payload}" in csv_body
    assert csv_body.splitlines()[0].startswith("id,scan_id,check_id")


@pytest.mark.xfail(strict=True, reason="BUG-03: later buckets skipped after malformed record")
def test_uploaded_malformed_bucket_does_not_hide_later_resources(api):
    snapshot = {
        "snapshot_taken_at": "2026-11-01T00:00:00Z",
        "accounts": [
            {
                "provider": "aws",
                "account_id": "111",
                "name": "iso",
                "resources": {
                    "s3_buckets": [
                        {
                            "name": "good-locked",
                            "public_access_block": {
                                "block_public_acls": True,
                                "ignore_public_acls": True,
                                "block_public_policy": True,
                                "restrict_public_buckets": True,
                            },
                        },
                        {"name": "broken", "public_access_block": "nope"},
                        {
                            "name": "also-good",
                            "public_access_block": {
                                "block_public_acls": True,
                                "ignore_public_acls": True,
                                "block_public_policy": True,
                                "restrict_public_buckets": True,
                            },
                        },
                    ],
                    "security_groups": [],
                    "iam_users": [],
                },
            }
        ],
    }
    upload_id = upload_snapshot(api, snapshot)
    scan = start_and_wait(api, ACME_ADMIN, {"upload_id": upload_id})
    findings = api.get(
        f"/api/scans/{scan['id']}/findings?page_size=100", headers=ACME_ADMIN
    ).json()["items"]
    names = {item["resource_id"] for item in findings}
    assert "also-good" in names


@pytest.fixture(scope="module")
def acme_scan(api):
    return start_and_wait(api, ACME_ADMIN)


def test_findings_total_matches_scan_counts(api, acme_scan):
    items = all_findings(api, ACME_ADMIN, acme_scan["id"])
    assert len(items) == sum(acme_scan["counts"].values())
    by_status = Counter(item["status"] for item in items)
    assert dict(by_status) == {k: v for k, v in acme_scan["counts"].items() if v}
    fails_by_severity = Counter(i["severity"] for i in items if i["status"] == "FAIL")
    assert {k: v for k, v in acme_scan["fail_by_severity"].items() if v} == dict(fails_by_severity)


def test_pages_do_not_overlap_and_add_up_to_the_full_list(api, acme_scan):
    base = f"/api/scans/{acme_scan['id']}/findings"
    full = [i["id"] for i in all_findings(api, ACME_ADMIN, acme_scan["id"])]
    stitched: list[int] = []
    page = 1
    while True:
        body = api.get(f"{base}?page={page}&page_size=7", headers=ACME_ADMIN).json()
        assert body["page"] == page and body["page_size"] == 7
        assert body["total"] == len(full)
        stitched.extend(i["id"] for i in body["items"])
        if len(body["items"]) < 7:
            break
        page += 1
    assert stitched == full


def test_page_past_the_end_is_an_empty_200(api, acme_scan):
    response = api.get(
        f"/api/scans/{acme_scan['id']}/findings?page=999&page_size=25", headers=ACME_ADMIN
    )
    assert response.status_code == 200
    assert response.json()["items"] == []


@pytest.mark.parametrize("query", ["page=0", "page=-1", "page_size=0", "page_size=101", "page=abc"])
def test_invalid_paging_parameters_are_422(api, acme_scan, query):
    response = api.get(f"/api/scans/{acme_scan['id']}/findings?{query}", headers=ACME_ADMIN)
    assert response.status_code == 422


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("status", "FAIL"),
        ("status", "CANNOT_SCAN"),
        ("severity", "CRITICAL"),
        ("provider", "aws"),
        ("provider", "gcp"),
        ("account_id", "acme-gcp-platform"),
        ("check_id", "AWS-S3-01"),
    ],
)
def test_each_filter_only_returns_matching_rows(api, acme_scan, field, value):
    items = all_findings(api, ACME_ADMIN, acme_scan["id"], f"&{field}={value}")
    assert items, f"expected at least one {field}={value} finding in the Acme inventory"
    assert {item[field] for item in items} == {value}


def test_filters_combine_with_and(api, acme_scan):
    items = all_findings(
        api, ACME_ADMIN, acme_scan["id"], "&status=FAIL&severity=CRITICAL&provider=aws"
    )
    assert items
    assert all(
        i["status"] == "FAIL" and i["severity"] == "CRITICAL" and i["provider"] == "aws"
        for i in items
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("status", "fail"),
        ("provider", "AWS"),
        ("check_id", "aws-s3-01"),
        ("account_id", "ACME-GCP-PLATFORM"),
    ],
)
def test_text_filters_ignore_case(api, acme_scan, field, value):
    lower = all_findings(api, ACME_ADMIN, acme_scan["id"], f"&{field}={value}")
    exact = all_findings(
        api,
        ACME_ADMIN,
        acme_scan["id"],
        f"&{field}={value.upper() if field != 'account_id' else 'acme-gcp-platform'}",
    )
    assert lower and [i["id"] for i in lower] == [i["id"] for i in exact]


@pytest.mark.xfail(
    strict=True, reason="BUG-15: severity filter is case-sensitive, the others are not"
)
def test_severity_filter_ignores_case(api, acme_scan):
    upper = all_findings(api, ACME_ADMIN, acme_scan["id"], "&severity=CRITICAL")
    lower = all_findings(api, ACME_ADMIN, acme_scan["id"], "&severity=critical")
    assert upper and [i["id"] for i in lower] == [i["id"] for i in upper]


def test_filter_with_no_matches_returns_no_items(api, acme_scan):
    response = api.get(
        f"/api/scans/{acme_scan['id']}/findings?account_id=does-not-exist", headers=ACME_ADMIN
    )
    assert response.status_code == 200
    assert response.json()["items"] == []


def _csv_rows(api, scan_id, query=""):
    response = api.get(f"/api/scans/{scan_id}/findings.csv{query}", headers=ACME_ADMIN)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert f"scan-{scan_id}-findings.csv" in response.headers["content-disposition"]
    return list(csv.DictReader(io.StringIO(response.text)))


def test_csv_contains_every_finding_and_ignores_paging(api, acme_scan):
    total = sum(acme_scan["counts"].values())
    assert len(_csv_rows(api, acme_scan["id"])) == total
    assert len(_csv_rows(api, acme_scan["id"], "?page=2&page_size=5")) == total


def test_csv_applies_the_same_filters_as_the_list(api, acme_scan):
    rows = _csv_rows(api, acme_scan["id"], "?status=FAIL&severity=CRITICAL")
    listed = all_findings(api, ACME_ADMIN, acme_scan["id"], "&status=FAIL&severity=CRITICAL")
    assert rows
    assert {r["id"] for r in rows} == {str(i["id"]) for i in listed}


def test_csv_round_trips_commas_quotes_and_newlines(api):
    description = 'rule "A", for ops\nsecond line'
    snapshot = gcp_snapshot("g-csv", [firewall_rule("fw-csv", ["22"], description)])
    scan = start_and_wait(api, ACME_ADMIN, {"upload_id": upload_snapshot(api, snapshot)})
    rows = _csv_rows(api, scan["id"], "?check_id=GCP-VPC-01")
    assert len(rows) == 1
    assert rows[0]["resource_description"] == description
    assert rows[0]["resource_id"] == "fw-csv"
