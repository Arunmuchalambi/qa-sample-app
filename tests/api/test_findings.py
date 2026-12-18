import pytest

from tests.api.conftest import ACME_ADMIN, start_and_wait, upload_snapshot


def test_findings_sort_fail_then_cannot_scan_then_pass(api):
    scan = start_and_wait(api, ACME_ADMIN)
    items = api.get(
        f"/api/scans/{scan['id']}/findings?page_size=100", headers=ACME_ADMIN
    ).json()["items"]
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
    csv_body = api.get(
        f"/api/scans/{scan['id']}/findings.csv", headers=ACME_ADMIN
    ).text
    assert f"'{payload}" in csv_body
    # Export is the filtered result set, not just the current UI page.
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
