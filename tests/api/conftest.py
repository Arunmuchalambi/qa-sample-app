import json
import os
import time

import httpx
import pyotp
import pytest

API_BASE_URL = os.environ.get("API_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
DB_PATH = os.environ.get("DB_PATH", "/tmp/mg_scans.db")

ACME_ADMIN = {"X-API-Key": "acme-admin-key-01"}
ACME_VIEWER = {"X-API-Key": "acme-viewer-key-01"}
GLOBEX_ADMIN = {"X-API-Key": "globex-admin-key-01"}
GLOBEX_VIEWER = {"X-API-Key": "globex-viewer-key-01"}

USERS = {
    "alice": {
        "email": "alice@acme.example",
        "password": "AcmeAdmin!2026",
        "totp": "JBSWY3DPEHPK3PXP",
    },
    "bob": {
        "email": "bob@acme.example",
        "password": "AcmeViewer!2026",
        "totp": "JBSWY3DPEHPK3PXQ",
    },
}


@pytest.fixture(scope="session")
def api():
    with httpx.Client(base_url=API_BASE_URL, timeout=30.0) as client:
        health = client.get("/api/health")
        health.raise_for_status()
        yield client


@pytest.fixture
def db_path():
    return DB_PATH


def wait_for_scan(client: httpx.Client, scan_id: str, headers: dict, timeout: float = 20.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        response = client.get(f"/api/scans/{scan_id}", headers=headers)
        response.raise_for_status()
        last = response.json()
        if last["status"] != "RUNNING":
            return last
        time.sleep(0.2)
    raise AssertionError(f"Scan {scan_id} still RUNNING after {timeout}s: {last}")


def start_and_wait(client: httpx.Client, headers: dict, payload=None):
    response = client.post("/api/scans", headers=headers, json=payload or {})
    assert response.status_code == 202, response.text
    scan_id = response.json()["id"]
    return wait_for_scan(client, scan_id, headers)


def totp_now(secret: str) -> str:
    return pyotp.TOTP(secret).now()


def upload_snapshot(client: httpx.Client, snapshot: dict, headers=None) -> str:
    headers = headers or ACME_ADMIN
    presign = client.post(
        "/api/uploads/presign",
        headers=headers,
        json={"filename": "snapshot.json", "content_type": "application/json"},
    )
    assert presign.status_code == 201, presign.text
    body = presign.json()
    put = client.put(
        body["upload_url"],
        headers=headers,
        content=json.dumps(snapshot).encode("utf-8"),
    )
    assert put.status_code == 200, put.text
    return body["upload_id"]


def all_findings(client: httpx.Client, headers: dict, scan_id: str, query: str = "") -> list[dict]:
    """Walk every page of /findings and return the items in API order."""
    items: list[dict] = []
    page = 1
    while True:
        response = client.get(
            f"/api/scans/{scan_id}/findings?page={page}&page_size=100{query}", headers=headers
        )
        assert response.status_code == 200, response.text
        batch = response.json()["items"]
        items.extend(batch)
        if len(batch) < 100:
            return items
        page += 1


def gcp_snapshot(account_id: str, rules: list[dict]) -> dict:
    return {
        "snapshot_taken_at": "2026-11-01T00:00:00Z",
        "accounts": [
            {
                "provider": "gcp",
                "account_id": account_id,
                "name": account_id,
                "resources": {"gcs_buckets": [], "firewall_rules": rules},
            }
        ],
    }


def firewall_rule(name: str, ports: list[str], description: str | None = None) -> dict:
    rule = {
        "name": name,
        "direction": "INGRESS",
        "disabled": False,
        "source_ranges": ["0.0.0.0/0"],
        "allowed": [{"IPProtocol": "tcp", "ports": ports}],
    }
    if description is not None:
        rule["description"] = description
    return rule
