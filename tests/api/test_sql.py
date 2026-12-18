import json
import sqlite3
from collections import Counter
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path

import pytest

from tests.api.conftest import ACME_ADMIN, GLOBEX_ADMIN, start_and_wait


def test_completed_scan_row_counts_match_api(api, db_path):
    scan = start_and_wait(api, GLOBEX_ADMIN)
    conn = sqlite3.connect(db_path, timeout=30)
    try:
        db_count = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE scan_id = ?", (scan["id"],)
        ).fetchone()[0]
        status = conn.execute("SELECT status FROM scans WHERE id = ?", (scan["id"],)).fetchone()[0]
    finally:
        conn.close()
    api_total = api.get(
        f"/api/scans/{scan['id']}/findings?page_size=100", headers=GLOBEX_ADMIN
    ).json()["total"]
    assert status == "COMPLETED"
    assert db_count == api_total
    assert db_count == sum(scan["counts"].values())


@pytest.mark.xfail(strict=True, reason="BUG-07: DELETE scan leaves findings; SQLite FKs are off")
def test_delete_scan_cascades_findings(api, db_path):
    scan = start_and_wait(api, ACME_ADMIN, {"account_ids": ["998877665544"]})
    deleted = api.delete(f"/api/scans/{scan['id']}", headers=ACME_ADMIN)
    assert deleted.status_code == 204
    conn = sqlite3.connect(db_path, timeout=30)
    try:
        scans = conn.execute("SELECT COUNT(*) FROM scans WHERE id = ?", (scan["id"],)).fetchone()[0]
        findings = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE scan_id = ?", (scan["id"],)
        ).fetchone()[0]
    finally:
        conn.close()
    assert scans == 0
    assert findings == 0


def query(db_path, sql, params=()):
    conn = sqlite3.connect(db_path, timeout=30)
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def half_up(value: Decimal) -> float:
    return float(value.quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def test_scan_row_records_org_accounts_and_timestamps(api, db_path):
    scan = start_and_wait(api, GLOBEX_ADMIN)
    ((org_id, status, started, finished, accounts, error),) = query(
        db_path,
        "SELECT org_id, status, started_at, finished_at, account_ids, error "
        "FROM scans WHERE id = ?",
        (scan["id"],),
    )
    assert org_id == "org_globex"
    assert status == "COMPLETED"
    assert started and finished and finished >= started
    assert json.loads(accounts) == scan["account_ids"]
    assert error is None


def test_every_finding_belongs_to_an_account_that_was_scanned(api, db_path):
    scan = start_and_wait(api, ACME_ADMIN)
    rows = query(
        db_path, "SELECT DISTINCT account_id FROM findings WHERE scan_id = ?", (scan["id"],)
    )
    assert {r[0] for r in rows} <= set(scan["account_ids"])


def test_sort_ranks_agree_with_status_and_severity(api, db_path):
    scan = start_and_wait(api, ACME_ADMIN)
    rows = query(
        db_path,
        "SELECT DISTINCT status, status_rank, severity, severity_rank "
        "FROM findings WHERE scan_id = ?",
        (scan["id"],),
    )
    status_rank = {"FAIL": 0, "CANNOT_SCAN": 1, "PASS": 2}
    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    for status, s_rank, severity, v_rank in rows:
        assert (s_rank, v_rank) == (status_rank[status], severity_rank[severity])


def test_account_level_cannot_scan_rows_have_no_resource_id(api, db_path):
    scan = start_and_wait(api, ACME_ADMIN, {"account_ids": ["998877665544"]})
    rows = query(
        db_path,
        "SELECT check_id, status, resource_id FROM findings "
        "WHERE scan_id = ? AND check_id = 'AWS-IAM-01'",
        (scan["id"],),
    )
    assert rows == [("AWS-IAM-01", "CANNOT_SCAN", None)]


def test_no_duplicate_findings_for_the_same_resource_and_check(api, db_path):
    scan = start_and_wait(api, ACME_ADMIN)
    duplicates = query(
        db_path,
        "SELECT check_id, account_id, resource_id, COUNT(*) FROM findings WHERE scan_id = ? "
        "AND resource_id IS NOT NULL GROUP BY 1, 2, 3 HAVING COUNT(*) > 1",
        (scan["id"],),
    )
    assert duplicates == []


def test_scores_recomputed_from_rows_match_the_api(api, db_path):
    scan = start_and_wait(api, ACME_ADMIN)
    tallies = query(
        db_path,
        "SELECT account_id, status, COUNT(*) FROM findings WHERE scan_id = ? GROUP BY 1, 2",
        (scan["id"],),
    )
    per_account: dict[str, Counter] = {}
    for account_id, status, count in tallies:
        per_account.setdefault(account_id, Counter())[status] = count

    total_pass = total_fail = 0
    for account_id, counts in per_account.items():
        passed, failed = counts["PASS"], counts["FAIL"]
        total_pass, total_fail = total_pass + passed, total_fail + failed
        expected = (
            half_up(Decimal(100 * passed) / Decimal(passed + failed)) if passed + failed else None
        )
        assert scan["account_scores"][account_id] == expected, account_id
    assert scan["score"] == half_up(Decimal(100 * total_pass) / Decimal(total_pass + total_fail))


def test_org_scan_totals_in_sqlite_match_the_list_endpoint(api, db_path):
    start_and_wait(api, GLOBEX_ADMIN)
    for headers, org in ((ACME_ADMIN, "org_acme"), (GLOBEX_ADMIN, "org_globex")):
        (count,) = query(db_path, "SELECT COUNT(*) FROM scans WHERE org_id = ?", (org,))[0]
        assert api.get("/api/scans?page_size=1", headers=headers).json()["total"] == count


def test_upload_row_goes_from_pending_to_ready_and_points_at_a_file(api, db_path):
    presign = api.post(
        "/api/uploads/presign",
        headers=ACME_ADMIN,
        json={"filename": "state.json", "content_type": "application/json"},
    ).json()
    sql = "SELECT org_id, filename, status, file_path FROM uploads WHERE id = ?"
    assert query(db_path, sql, (presign["upload_id"],)) == [
        ("org_acme", "state.json", "PENDING", None)
    ]
    put = api.put(presign["upload_url"], headers=ACME_ADMIN, content=b'{"accounts": []}')
    assert put.status_code == 200
    ((org_id, _, status, file_path),) = query(db_path, sql, (presign["upload_id"],))
    assert (org_id, status) == ("org_acme", "READY")
    assert file_path and Path(file_path).name == f"{presign['upload_id']}.json"
