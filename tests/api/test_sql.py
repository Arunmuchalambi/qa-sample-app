import sqlite3

import pytest

from tests.api.conftest import ACME_ADMIN, GLOBEX_ADMIN, start_and_wait


def test_completed_scan_row_counts_match_api(api, db_path):
    scan = start_and_wait(api, GLOBEX_ADMIN)
    conn = sqlite3.connect(db_path, timeout=30)
    try:
        db_count = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE scan_id = ?", (scan["id"],)
        ).fetchone()[0]
        status = conn.execute(
            "SELECT status FROM scans WHERE id = ?", (scan["id"],)
        ).fetchone()[0]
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
        scans = conn.execute(
            "SELECT COUNT(*) FROM scans WHERE id = ?", (scan["id"],)
        ).fetchone()[0]
        findings = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE scan_id = ?", (scan["id"],)
        ).fetchone()[0]
    finally:
        conn.close()
    assert scans == 0
    assert findings == 0
