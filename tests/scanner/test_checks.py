from datetime import timedelta

import pytest
from app.checks import (
    CHECK_CATALOG,
    check_aws_ec2_01,
    check_aws_iam_01,
    check_aws_s3_01,
    check_az_nsg_01,
    check_gcp_gcs_01,
    check_gcp_gcs_02,
    check_gcp_vpc_01,
    compute_score,
    parse_utc,
    run_collection,
    scan_account,
)

from tests.scanner.conftest import s3_bucket, sg


def test_score_half_up_and_empty():
    assert compute_score(1, 1) == 50.0
    assert compute_score(2, 1) == 66.7
    assert compute_score(0, 0) is None
    assert compute_score(14, 10) == 58.3


def test_s3_all_flags_true_pass(taken_at):
    status, _ = check_aws_s3_01(s3_bucket(), taken_at)
    assert status == "PASS"


def test_s3_null_block_fails(taken_at):
    status, details = check_aws_s3_01(
        {"name": "logs", "public_access_block": None}, taken_at
    )
    assert status == "FAIL"
    assert "public access block" in details.lower()


def test_s3_missing_flag_fails(taken_at):
    bucket = s3_bucket()
    del bucket["public_access_block"]["restrict_public_buckets"]
    status, details = check_aws_s3_01(bucket, taken_at)
    assert status == "FAIL"
    assert "restrict_public_buckets" in details


def test_s3_missing_block_field_is_cannot_scan(taken_at):
    with pytest.raises(ValueError):
        check_aws_s3_01({"name": "logs"}, taken_at)


def test_s3_non_bool_is_cannot_scan(taken_at):
    bucket = s3_bucket()
    bucket["public_access_block"]["block_public_acls"] = "yes"
    with pytest.raises(ValueError):
        check_aws_s3_01(bucket, taken_at)


def test_ec2_ssh_open_ipv4_fails(taken_at):
    status, _ = check_aws_ec2_01(sg(), taken_at)
    assert status == "FAIL"


@pytest.mark.xfail(strict=True, reason="BUG-01: AWS-EC2-01 ignores ::/0")
def test_ec2_ssh_open_ipv6_fails(taken_at):
    status, _ = check_aws_ec2_01(sg(cidrs=["::/0"]), taken_at)
    assert status == "FAIL"


def test_ec2_rdp_range_fails(taken_at):
    status, _ = check_aws_ec2_01(sg(from_port=3380, to_port=3400), taken_at)
    assert status == "FAIL"


def test_ec2_https_open_passes(taken_at):
    status, _ = check_aws_ec2_01(sg(from_port=443, to_port=443), taken_at)
    assert status == "PASS"


def test_ec2_udp_open_passes(taken_at):
    status, _ = check_aws_ec2_01(sg(protocol="udp", from_port=53, to_port=53), taken_at)
    assert status == "PASS"


def test_ec2_office_cidr_ssh_passes(taken_at):
    status, _ = check_aws_ec2_01(sg(cidrs=["198.51.100.0/24"]), taken_at)
    assert status == "PASS"


def test_ec2_all_protocols_fails(taken_at):
    group = sg(protocol="-1", from_port=None, to_port=None)
    status, _ = check_aws_ec2_01(group, taken_at)
    assert status == "FAIL"


def test_iam_inactive_old_key_passes(taken_at):
    user = {
        "user_name": "ex-vendor",
        "access_keys": [
            {
                "key_id": "AKIAOLD",
                "status": "Inactive",
                "created_at": "2024-03-10T00:00:00Z",
            }
        ],
    }
    status, _ = check_aws_iam_01(user, taken_at)
    assert status == "PASS"


@pytest.mark.xfail(strict=True, reason="BUG-02: exactly 90 days is treated as FAIL")
def test_iam_exactly_90_days_passes(taken_at):
    created = (taken_at - timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
    user = {
        "user_name": "deploy-bot",
        "access_keys": [{"key_id": "AKIA90", "status": "Active", "created_at": created}],
    }
    status, _ = check_aws_iam_01(user, taken_at)
    assert status == "PASS"


def test_iam_89_days_passes(taken_at):
    created = (taken_at - timedelta(days=89)).strftime("%Y-%m-%dT%H:%M:%SZ")
    user = {
        "user_name": "fresh-bot",
        "access_keys": [{"key_id": "AKIA89", "status": "Active", "created_at": created}],
    }
    status, _ = check_aws_iam_01(user, taken_at)
    assert status == "PASS"


def test_iam_over_90_days_fails(taken_at):
    created = (taken_at - timedelta(days=90, seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    user = {
        "user_name": "legacy-sync",
        "access_keys": [{"key_id": "AKIA91", "status": "Active", "created_at": created}],
    }
    status, _ = check_aws_iam_01(user, taken_at)
    assert status == "FAIL"


def test_azure_nsg_star_ssh_fails(taken_at):
    nsg = {
        "name": "nsg-bastion-open",
        "rules": [
            {
                "name": "allow-ssh-star",
                "direction": "Inbound",
                "access": "Allow",
                "protocol": "Tcp",
                "source": "*",
                "destination_ports": "22",
            }
        ],
    }
    status, _ = check_az_nsg_01(nsg, taken_at)
    assert status == "FAIL"


def test_azure_internet_source_is_case_insensitive(taken_at):
    nsg = {
        "name": "nsg-rdp-internet",
        "rules": [
            {
                "name": "allow-rdp",
                "direction": "INBOUND",
                "access": "Allow",
                "protocol": "TCP",
                "source": "Internet",
                "destination_ports": "3389",
            }
        ],
    }
    status, _ = check_az_nsg_01(nsg, taken_at)
    assert status == "FAIL"


def test_azure_deny_and_outbound_pass(taken_at):
    nsg = {
        "name": "nsg-egress-deny",
        "rules": [
            {
                "name": "deny-ssh-in",
                "direction": "Inbound",
                "access": "Deny",
                "protocol": "Tcp",
                "source": "Internet",
                "destination_ports": "22",
            },
            {
                "name": "allow-ssh-out",
                "direction": "Outbound",
                "access": "Allow",
                "protocol": "Tcp",
                "source": "*",
                "destination_ports": "22",
            },
        ],
    }
    status, _ = check_az_nsg_01(nsg, taken_at)
    assert status == "PASS"


def test_gcs_allusers_fails(taken_at):
    bucket = {
        "name": "media",
        "iam_bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}],
    }
    status, _ = check_gcp_gcs_01(bucket, taken_at)
    assert status == "FAIL"


def test_gcs_all_authenticated_users_fails(taken_at):
    bucket = {
        "name": "reports",
        "iam_bindings": [
            {"role": "roles/storage.objectViewer", "members": ["allAuthenticatedUsers"]}
        ],
    }
    status, _ = check_gcp_gcs_01(bucket, taken_at)
    assert status == "FAIL"


def test_gcs_uniform_false_fails(taken_at):
    status, _ = check_gcp_gcs_02(
        {"name": "warehouse", "uniform_bucket_level_access": False}, taken_at
    )
    assert status == "FAIL"


def test_gcs_uniform_missing_cannot_scan(taken_at):
    with pytest.raises(ValueError):
        check_gcp_gcs_02({"name": "warehouse"}, taken_at)


def test_gcp_disabled_and_egress_pass(taken_at):
    disabled = {
        "name": "fw-legacy-disabled",
        "direction": "INGRESS",
        "disabled": True,
        "source_ranges": ["0.0.0.0/0"],
        "allowed": [{"IPProtocol": "all"}],
    }
    egress = {
        "name": "fw-outbound-ssh",
        "direction": "EGRESS",
        "disabled": False,
        "source_ranges": ["0.0.0.0/0"],
        "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
    }
    assert check_gcp_vpc_01(disabled, taken_at)[0] == "PASS"
    assert check_gcp_vpc_01(egress, taken_at)[0] == "PASS"


def test_gcp_omitted_ports_and_ipv6_fail(taken_at):
    omitted = {
        "name": "fw-all-tcp",
        "direction": "INGRESS",
        "disabled": False,
        "source_ranges": ["0.0.0.0/0"],
        "allowed": [{"IPProtocol": "tcp"}],
    }
    ipv6 = {
        "name": "fw-ssh-v6",
        "direction": "INGRESS",
        "disabled": False,
        "source_ranges": ["::/0"],
        "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
    }
    assert check_gcp_vpc_01(omitted, taken_at)[0] == "FAIL"
    assert check_gcp_vpc_01(ipv6, taken_at)[0] == "FAIL"


def test_gcp_open_rdp_fails(taken_at):
    rule = {
        "name": "fw-vendor-rdp",
        "direction": "INGRESS",
        "disabled": False,
        "source_ranges": ["0.0.0.0/0"],
        "allowed": [{"IPProtocol": "tcp", "ports": ["3389"]}],
    }
    status, _ = check_gcp_vpc_01(rule, taken_at)
    assert status == "FAIL"


@pytest.mark.xfail(strict=True, reason="BUG-03: malformed record aborts remaining resources")
def test_malformed_record_does_not_abort_rest(taken_at):
    check = next(c for c in CHECK_CATALOG if c.id == "AWS-S3-01")
    resources = [
        s3_bucket("good-locked"),
        {"name": "broken", "public_access_block": "nope"},
        s3_bucket("also-good"),
    ]
    findings = run_collection(check, "111", resources, taken_at)
    by_id = {f.resource_id: f.status for f in findings}
    assert by_id.get("good-locked") == "PASS"
    assert any(f.status == "CANNOT_SCAN" for f in findings)
    assert by_id.get("also-good") == "PASS"


def test_collection_error_emits_single_cannot_scan(taken_at):
    account = {
        "provider": "aws",
        "account_id": "998877665544",
        "errors": {"iam_users": "AccessDenied"},
        "resources": {"s3_buckets": [s3_bucket("sandbox")], "security_groups": []},
    }
    findings = scan_account(account, taken_at)
    iam = [f for f in findings if f.check_id == "AWS-IAM-01"]
    assert len(iam) == 1
    assert iam[0].status == "CANNOT_SCAN"
    assert iam[0].resource_id is None
    assert "AccessDenied" in iam[0].details


def test_missing_collection_yields_zero_findings(taken_at):
    account = {
        "provider": "aws",
        "account_id": "z",
        "errors": {},
        "resources": {},
    }
    assert scan_account(account, taken_at) == []


def test_parse_utc_requires_offset():
    with pytest.raises(ValueError):
        parse_utc("2026-11-01T00:00:00")
    parsed = parse_utc("2026-11-01T00:00:00Z")
    assert parsed.tzinfo is not None
