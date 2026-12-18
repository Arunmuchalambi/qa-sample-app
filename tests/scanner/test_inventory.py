import json
from pathlib import Path

import pytest
from app.checks import parse_utc, scan_snapshot

DATA = Path(__file__).resolve().parents[2] / "data"


def _index(findings):
    return {(f.account_id, f.check_id, f.resource_id): f.status for f in findings}


def test_acme_inventory_matches_spec_outcomes():
    snapshot = json.loads((DATA / "acme_inventory.json").read_text())
    account_ids = [a["account_id"] for a in snapshot["accounts"]]
    findings = scan_snapshot(snapshot, account_ids)
    got = _index(findings)

    expected = {
        ("445566778899", "AWS-S3-01", "acme-prod-assets"): "PASS",
        ("445566778899", "AWS-S3-01", "acme-public-exports"): "FAIL",
        ("445566778899", "AWS-S3-01", "acme-audit-logs"): "FAIL",
        ("445566778899", "AWS-EC2-01", "sg-acme-web-01"): "PASS",
        ("445566778899", "AWS-EC2-01", "sg-acme-range-rdp"): "FAIL",
        ("445566778899", "AWS-EC2-01", "sg-acme-corp-ssh"): "PASS",
        ("445566778899", "AWS-EC2-01", "sg-acme-udp-dns"): "PASS",
        ("445566778899", "AWS-EC2-01", "sg-acme-all-open"): "FAIL",
        ("445566778899", "AWS-IAM-01", "legacy-sync"): "FAIL",
        ("445566778899", "AWS-IAM-01", "ex-vendor"): "PASS",
        ("998877665544", "AWS-S3-01", "acme-sandbox-artifacts"): "PASS",
        ("998877665544", "AWS-EC2-01", "sg-sbx-bad-port"): "CANNOT_SCAN",
        ("998877665544", "AWS-IAM-01", None): "CANNOT_SCAN",
        ("3d7c1b2e-9a40-4f18-8c2d-7e6f5a4b3c21", "AZ-NSG-01", "nsg-app-tier"): "PASS",
        ("3d7c1b2e-9a40-4f18-8c2d-7e6f5a4b3c21", "AZ-NSG-01", "nsg-bastion-open"): "FAIL",
        ("3d7c1b2e-9a40-4f18-8c2d-7e6f5a4b3c21", "AZ-NSG-01", "nsg-egress-deny"): "PASS",
        ("acme-gcp-platform", "GCP-GCS-01", "acme-gcp-media"): "FAIL",
        ("acme-gcp-platform", "GCP-GCS-02", "acme-gcp-media"): "PASS",
        ("acme-gcp-platform", "GCP-GCS-01", "acme-gcp-warehouse"): "PASS",
        ("acme-gcp-platform", "GCP-GCS-02", "acme-gcp-warehouse"): "FAIL",
        ("acme-gcp-platform", "GCP-VPC-01", "fw-iap-ssh"): "PASS",
        ("acme-gcp-platform", "GCP-VPC-01", "fw-vendor-rdp"): "FAIL",
        ("acme-gcp-platform", "GCP-VPC-01", "fw-legacy-disabled"): "PASS",
        ("acme-gcp-platform", "GCP-VPC-01", "fw-outbound-ssh"): "PASS",
    }
    for key, status in expected.items():
        assert got[key] == status, f"{key}: expected {status}, got {got.get(key)}"


@pytest.mark.xfail(strict=True, reason="BUG-01: sg-acme-ssh-v6 should FAIL for ::/0 SSH")
def test_acme_ipv6_bastion_fails():
    snapshot = json.loads((DATA / "acme_inventory.json").read_text())
    findings = scan_snapshot(snapshot, ["445566778899"])
    match = next(f for f in findings if f.resource_id == "sg-acme-ssh-v6")
    assert match.status == "FAIL"


@pytest.mark.xfail(strict=True, reason="BUG-02: deploy-bot key is exactly 90 days old")
def test_acme_deploy_bot_exactly_90_days_passes():
    snapshot = json.loads((DATA / "acme_inventory.json").read_text())
    findings = scan_snapshot(snapshot, ["445566778899"])
    match = next(f for f in findings if f.resource_id == "deploy-bot")
    assert match.status == "PASS"


def test_globex_inventory_open_ssh_fails():
    snapshot = json.loads((DATA / "globex_inventory.json").read_text())
    findings = scan_snapshot(snapshot, ["102030405060"])
    got = _index(findings)
    assert got[("102030405060", "AWS-S3-01", "globex-backups-private")] == "PASS"
    assert got[("102030405060", "AWS-EC2-01", "sg-globex-ssh-open")] == "FAIL"
    assert parse_utc(snapshot["snapshot_taken_at"]).year == 2026
