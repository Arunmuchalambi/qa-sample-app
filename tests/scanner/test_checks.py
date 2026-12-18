import time
from datetime import timedelta

import pytest
from app.checks import (
    CHECK_CATALOG,
    compute_score,
    parse_utc,
    run_collection,
    scan_account,
    scan_snapshot,
)

from tests.scanner.conftest import s3_bucket, sg

CHECKS = {c.id: c for c in CHECK_CATALOG}


def status_of(check_id, record, taken_at):
    """Run one record through run_collection, the way the scanner does, and return its status."""
    findings = run_collection(CHECKS[check_id], "acct", [record], taken_at)
    assert len(findings) == 1
    return findings[0].status


def iso(taken_at, **delta):
    return (taken_at - timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


def fw(direction="INGRESS", disabled=False, ranges=("0.0.0.0/0",), allowed=None, name="fw"):
    return {
        "name": name,
        "direction": direction,
        "disabled": disabled,
        "source_ranges": list(ranges),
        "allowed": allowed if allowed is not None else [{"IPProtocol": "tcp", "ports": ["22"]}],
    }


def nsg_rule(ports="22", source="*", protocol="Tcp", access="Allow", direction="Inbound"):
    return {
        "name": "rule-1",
        "direction": direction,
        "access": access,
        "protocol": protocol,
        "source": source,
        "destination_ports": ports,
    }


def nsg(*rules):
    return {"name": "nsg-1", "rules": list(rules)}


def iam_user(*keys):
    return {"user_name": "u1", "access_keys": list(keys)}


def iam_key(status, created_at, key_id="AKIA1"):
    return {"key_id": key_id, "status": status, "created_at": created_at}


def bucket_with_flag(flag, value):
    bucket = s3_bucket()
    if value == "missing":
        del bucket["public_access_block"][flag]
    else:
        bucket["public_access_block"][flag] = value
    return bucket


# ---------------------------------------------------------------- catalog and scoring


def test_catalog_matches_spec_table():
    got = {c.id: (c.provider, c.severity) for c in CHECK_CATALOG}
    assert got == {
        "AWS-S3-01": ("aws", "HIGH"),
        "AWS-EC2-01": ("aws", "CRITICAL"),
        "AWS-IAM-01": ("aws", "MEDIUM"),
        "AZ-NSG-01": ("azure", "CRITICAL"),
        "GCP-GCS-01": ("gcp", "HIGH"),
        "GCP-GCS-02": ("gcp", "LOW"),
        "GCP-VPC-01": ("gcp", "CRITICAL"),
    }


@pytest.mark.parametrize(
    ("passed", "failed", "expected"),
    [
        (1, 1, 50.0),
        (2, 1, 66.7),
        (14, 10, 58.3),
        (1, 15, 6.3),  # 6.25 rounds half up, not to even
        (5, 3, 62.5),
        (0, 5, 0.0),
        (5, 0, 100.0),
        (0, 0, None),
    ],
)
def test_score_rounds_half_up_and_handles_empty(passed, failed, expected):
    assert compute_score(passed, failed) == expected


def test_cannot_scan_does_not_change_the_score(taken_at):
    account = {
        "provider": "aws",
        "account_id": "a",
        "resources": {"s3_buckets": [s3_bucket("ok"), {"name": "bad", "public_access_block": 5}]},
    }
    findings = scan_account(account, taken_at)
    passed = sum(f.status == "PASS" for f in findings)
    failed = sum(f.status == "FAIL" for f in findings)
    assert any(f.status == "CANNOT_SCAN" for f in findings)
    assert compute_score(passed, failed) == 100.0


# ---------------------------------------------------------------- every check, generic behaviour

PASSING = {
    "AWS-S3-01": s3_bucket("b"),
    "AWS-EC2-01": sg("sg-1", cidrs=["10.0.0.0/8"]),
    "AWS-IAM-01": {"user_name": "u", "access_keys": []},
    "AZ-NSG-01": nsg(nsg_rule(ports="443")),
    "GCP-GCS-01": {"name": "b", "iam_bindings": [{"role": "r", "members": ["user:a@x.example"]}]},
    "GCP-GCS-02": {"name": "b", "uniform_bucket_level_access": True},
    "GCP-VPC-01": fw(allowed=[{"IPProtocol": "tcp", "ports": ["443"]}]),
}

MALFORMED = {
    "AWS-S3-01": {"name": "m", "public_access_block": "nope"},
    "AWS-EC2-01": {"group_id": "m", "ingress": "nope"},
    "AWS-IAM-01": {"user_name": "m", "access_keys": "nope"},
    "AZ-NSG-01": {"name": "m", "rules": "nope"},
    "GCP-GCS-01": {"name": "m", "iam_bindings": "nope"},
    "GCP-GCS-02": {"name": "m", "uniform_bucket_level_access": "nope"},
    "GCP-VPC-01": {"name": "m", "disabled": "nope"},
}


@pytest.mark.parametrize("check_id", list(CHECKS))
def test_compliant_resource_passes_with_catalog_metadata(check_id, taken_at):
    resource = dict(PASSING[check_id])
    resource.setdefault(CHECKS[check_id].id_field, "res-1")
    findings = run_collection(CHECKS[check_id], "acct", [resource], taken_at)
    assert [f.status for f in findings] == ["PASS"]
    assert findings[0].severity == CHECKS[check_id].severity
    assert findings[0].provider == CHECKS[check_id].provider
    assert findings[0].resource_id == resource[CHECKS[check_id].id_field]


@pytest.mark.parametrize("check_id", list(CHECKS))
def test_malformed_record_is_cannot_scan_and_keeps_its_id(check_id, taken_at):
    record = dict(MALFORMED[check_id])
    id_field = CHECKS[check_id].id_field
    record[id_field] = "m"
    findings = run_collection(CHECKS[check_id], "acct", [record], taken_at)
    assert [f.status for f in findings] == ["CANNOT_SCAN"]
    assert findings[0].resource_id == "m"
    assert findings[0].details


@pytest.mark.parametrize("check_id", list(CHECKS))
def test_record_without_an_id_is_cannot_scan(check_id, taken_at):
    record = dict(PASSING[check_id])
    record.pop(CHECKS[check_id].id_field, None)
    findings = run_collection(CHECKS[check_id], "acct", [record], taken_at)
    assert [f.status for f in findings] == ["CANNOT_SCAN"]
    assert findings[0].resource_id is None


@pytest.mark.parametrize("check_id", list(CHECKS))
@pytest.mark.xfail(strict=True, reason="BUG-03: malformed record aborts remaining resources")
def test_malformed_record_does_not_hide_later_resources(check_id, taken_at):
    check = CHECKS[check_id]
    good_first = {**PASSING[check_id], check.id_field: "good-1"}
    bad = {**MALFORMED[check_id], check.id_field: "bad"}
    good_last = {**PASSING[check_id], check.id_field: "good-2"}
    findings = run_collection(check, "acct", [good_first, bad, good_last], taken_at)
    by_id = {f.resource_id: f.status for f in findings}
    assert by_id == {"good-1": "PASS", "bad": "CANNOT_SCAN", "good-2": "PASS"}


@pytest.mark.parametrize("check", CHECK_CATALOG, ids=lambda c: c.id)
def test_collection_error_gives_one_account_level_cannot_scan(check, taken_at):
    account = {
        "provider": check.provider,
        "account_id": "acct",
        "errors": {check.collection: "AccessDenied"},
        "resources": {check.collection: [PASSING[check.id]]},
    }
    findings = [f for f in scan_account(account, taken_at) if f.check_id == check.id]
    assert len(findings) == 1
    assert findings[0].status == "CANNOT_SCAN"
    assert findings[0].resource_id is None
    assert "AccessDenied" in findings[0].details


@pytest.mark.parametrize("check", CHECK_CATALOG, ids=lambda c: c.id)
def test_absent_or_empty_collection_yields_no_finding_for_that_check(check, taken_at):
    for resources in ({}, {check.collection: []}):
        account = {"provider": check.provider, "account_id": "acct", "resources": resources}
        assert [f for f in scan_account(account, taken_at) if f.check_id == check.id] == []


# ---------------------------------------------------------------- AWS-S3-01

S3_FLAGS = [
    "block_public_acls",
    "ignore_public_acls",
    "block_public_policy",
    "restrict_public_buckets",
]


def test_s3_all_four_flags_true_passes(taken_at):
    assert status_of("AWS-S3-01", s3_bucket(), taken_at) == "PASS"


@pytest.mark.parametrize("flag", S3_FLAGS)
@pytest.mark.parametrize("value", [False, None, "missing"], ids=["false", "null", "missing"])
def test_s3_any_flag_not_true_fails_and_names_the_flag(flag, value, taken_at):
    findings = run_collection(CHECKS["AWS-S3-01"], "a", [bucket_with_flag(flag, value)], taken_at)
    assert findings[0].status == "FAIL"
    assert flag in findings[0].details


def test_s3_no_public_access_block_fails(taken_at):
    bucket = {"name": "logs", "public_access_block": None}
    assert status_of("AWS-S3-01", bucket, taken_at) == "FAIL"


@pytest.mark.parametrize(
    "bucket",
    [
        {"name": "no-field"},
        bucket_with_flag("block_public_acls", "yes"),
        bucket_with_flag("restrict_public_buckets", 1),
        {"name": "str-block", "public_access_block": "on"},
    ],
    ids=["field-missing", "string-flag", "int-flag", "block-not-object"],
)
def test_s3_unreadable_record_is_cannot_scan(bucket, taken_at):
    assert status_of("AWS-S3-01", bucket, taken_at) == "CANNOT_SCAN"


# ---------------------------------------------------------------- AWS-EC2-01

OPEN = ["0.0.0.0/0"]


@pytest.mark.parametrize(
    ("protocol", "from_port", "to_port", "cidrs", "expected"),
    [
        ("tcp", 22, 22, OPEN, "FAIL"),
        ("tcp", 3389, 3389, OPEN, "FAIL"),
        ("TCP", 22, 22, OPEN, "FAIL"),
        ("tcp", 20, 25, OPEN, "FAIL"),
        ("tcp", 22, 80, OPEN, "FAIL"),
        ("tcp", 1, 22, OPEN, "FAIL"),
        ("tcp", 3380, 3400, OPEN, "FAIL"),
        ("tcp", 3389, 4000, OPEN, "FAIL"),
        ("tcp", 0, 65535, OPEN, "FAIL"),
        ("tcp", 22, 22, ["10.0.0.0/8", "0.0.0.0/0"], "FAIL"),
        ("-1", None, None, OPEN, "FAIL"),
        ("tcp", 21, 21, OPEN, "PASS"),
        ("tcp", 23, 23, OPEN, "PASS"),
        ("tcp", 23, 3388, OPEN, "PASS"),
        ("tcp", 3388, 3388, OPEN, "PASS"),
        ("tcp", 3390, 3390, OPEN, "PASS"),
        ("tcp", 443, 443, OPEN, "PASS"),
        ("udp", 22, 22, OPEN, "PASS"),
        ("udp", 0, 65535, OPEN, "PASS"),
        ("icmp", None, None, OPEN, "PASS"),
        ("tcp", 22, 22, ["198.51.100.0/24"], "PASS"),
        ("tcp", 22, 22, ["10.0.0.0/8", "172.16.0.0/12"], "PASS"),
        ("tcp", 22, 22, [], "PASS"),
        ("-1", None, None, ["10.0.0.0/8"], "PASS"),
        ("tcp", None, 22, OPEN, "CANNOT_SCAN"),
        ("tcp", 22, None, OPEN, "CANNOT_SCAN"),
        ("tcp", 30, 22, OPEN, "CANNOT_SCAN"),
        ("tcp", 22, 70000, OPEN, "CANNOT_SCAN"),
        ("tcp", -1, 22, OPEN, "CANNOT_SCAN"),
        ("tcp", True, 22, OPEN, "CANNOT_SCAN"),
        pytest.param(
            "tcp",
            22,
            22,
            ["::/0"],
            "FAIL",
            marks=pytest.mark.xfail(strict=True, reason="BUG-01: AWS-EC2-01 ignores ::/0"),
            id="ipv6-ssh",
        ),
        pytest.param(
            "tcp",
            3389,
            3389,
            ["::/0"],
            "FAIL",
            marks=pytest.mark.xfail(strict=True, reason="BUG-01: AWS-EC2-01 ignores ::/0"),
            id="ipv6-rdp",
        ),
        pytest.param(
            "-1",
            None,
            None,
            ["::/0"],
            "FAIL",
            marks=pytest.mark.xfail(strict=True, reason="BUG-01: AWS-EC2-01 ignores ::/0"),
            id="ipv6-all-protocols",
        ),
    ],
)
def test_ec2_ingress_matrix(protocol, from_port, to_port, cidrs, expected, taken_at):
    group = sg(protocol=protocol, from_port=from_port, to_port=to_port, cidrs=cidrs)
    assert status_of("AWS-EC2-01", group, taken_at) == expected


def test_ec2_any_one_bad_rule_fails_the_group(taken_at):
    group = sg(cidrs=["10.0.0.0/8"])
    group["ingress"].append({"protocol": "tcp", "from_port": 3389, "to_port": 3389, "cidrs": OPEN})
    assert status_of("AWS-EC2-01", group, taken_at) == "FAIL"


@pytest.mark.parametrize(
    "group",
    [
        {"group_id": "g", "ingress": None},
        {"group_id": "g", "ingress": ["not-an-object"]},
        {
            "group_id": "g",
            "ingress": [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidrs": "x"}],
        },
    ],
    ids=["ingress-null", "rule-not-object", "cidrs-not-list"],
)
def test_ec2_unreadable_record_is_cannot_scan(group, taken_at):
    assert status_of("AWS-EC2-01", group, taken_at) == "CANNOT_SCAN"


# ---------------------------------------------------------------- AWS-IAM-01 (90 day boundary)


@pytest.mark.parametrize(
    ("keys", "expected"),
    [
        pytest.param([("Active", {"days": 1})], "PASS", id="1-day-old"),
        pytest.param(
            [("Active", {"days": 89, "hours": 23, "minutes": 59, "seconds": 59})],
            "PASS",
            id="1s-under-90d",
        ),
        pytest.param([("Active", {"days": 90, "seconds": 1})], "FAIL", id="1s-over-90d"),
        pytest.param([("Active", {"days": 400})], "FAIL", id="400-days"),
        pytest.param([("Inactive", {"days": 400})], "PASS", id="inactive-old-key"),
        pytest.param([("inactive", {"days": 400})], "PASS", id="inactive-lowercase"),
        pytest.param([("ACTIVE", {"days": 120})], "FAIL", id="active-uppercase"),
        pytest.param(
            [("Active", {"days": 5}), ("Active", {"days": 200})], "FAIL", id="one-old-of-two"
        ),
        pytest.param(
            [("Inactive", {"days": 200}), ("Active", {"days": 5})],
            "PASS",
            id="old-inactive-new-active",
        ),
        pytest.param([], "PASS", id="no-keys"),
        pytest.param(
            [("Active", {"days": 90})],
            "PASS",
            marks=pytest.mark.xfail(
                strict=True, reason="BUG-02: exactly 90 days is treated as FAIL"
            ),
            id="exactly-90d",
        ),
    ],
)
def test_iam_key_age_boundary(keys, expected, taken_at):
    user = iam_user(
        *[iam_key(status, iso(taken_at, **age), f"AKIA{i}") for i, (status, age) in enumerate(keys)]
    )
    assert status_of("AWS-IAM-01", user, taken_at) == expected


@pytest.mark.parametrize(
    "key",
    [
        {"key_id": "k", "status": "Pending", "created_at": "2026-01-01T00:00:00Z"},
        {"key_id": "k", "status": "Active"},
        {"key_id": "k", "status": "Active", "created_at": "2026-01-01T00:00:00"},
        {"key_id": "k", "status": "Active", "created_at": "yesterday"},
    ],
    ids=["unknown-status", "missing-created-at", "naive-timestamp", "garbage-timestamp"],
)
def test_iam_unreadable_key_is_cannot_scan(key, taken_at):
    assert status_of("AWS-IAM-01", iam_user(key), taken_at) == "CANNOT_SCAN"


# ---------------------------------------------------------------- AZ-NSG-01


@pytest.mark.parametrize(
    ("rule", "expected"),
    [
        (nsg_rule(ports="22"), "FAIL"),
        (nsg_rule(ports="3389"), "FAIL"),
        (nsg_rule(ports="20-25"), "FAIL"),
        (nsg_rule(ports="3380-3400"), "FAIL"),
        (nsg_rule(ports="80,22"), "FAIL"),
        (nsg_rule(ports="80, 3389"), "FAIL"),
        (nsg_rule(ports="*"), "FAIL"),
        (nsg_rule(ports=22), "FAIL"),
        (nsg_rule(source="Internet"), "FAIL"),
        (nsg_rule(source="INTERNET"), "FAIL"),
        (nsg_rule(source="Any"), "FAIL"),
        (nsg_rule(source="0.0.0.0/0"), "FAIL"),
        (nsg_rule(protocol="*"), "FAIL"),
        (nsg_rule(protocol="TCP", direction="INBOUND", access="ALLOW"), "FAIL"),
        (nsg_rule(ports="21"), "PASS"),
        (nsg_rule(ports="23"), "PASS"),
        (nsg_rule(ports="23-3388"), "PASS"),
        (nsg_rule(ports="3390"), "PASS"),
        (nsg_rule(ports="80,443"), "PASS"),
        (nsg_rule(ports=80), "PASS"),
        (nsg_rule(protocol="Udp"), "PASS"),
        (nsg_rule(source="10.0.0.0/8"), "PASS"),
        (nsg_rule(source="VirtualNetwork"), "PASS"),
        (nsg_rule(access="Deny"), "PASS"),
        (nsg_rule(direction="Outbound"), "PASS"),
        (nsg_rule(ports=""), "CANNOT_SCAN"),
        (nsg_rule(ports="ssh"), "CANNOT_SCAN"),
        (nsg_rule(ports="30-22"), "CANNOT_SCAN"),
        (nsg_rule(ports="1-70000"), "CANNOT_SCAN"),
        (nsg_rule(ports=None), "CANNOT_SCAN"),
    ],
    ids=lambda v: None,
)
def test_azure_nsg_rule_matrix(rule, expected, taken_at):
    assert status_of("AZ-NSG-01", nsg(rule), taken_at) == expected


def test_azure_deny_rule_does_not_hide_a_later_allow_rule(taken_at):
    group = nsg(nsg_rule(access="Deny"), nsg_rule(ports="3389"))
    assert status_of("AZ-NSG-01", group, taken_at) == "FAIL"


def test_azure_ignored_rule_types_do_not_need_valid_ports(taken_at):
    group = nsg(
        nsg_rule(ports="garbage", direction="Outbound"), nsg_rule(ports="garbage", access="Deny")
    )
    assert status_of("AZ-NSG-01", group, taken_at) == "PASS"


# ---------------------------------------------------------------- GCP-GCS-01 / GCS-02


def gcs(*bindings):
    return {
        "name": "b",
        "iam_bindings": [{"role": "roles/storage.objectViewer", "members": m} for m in bindings],
    }


@pytest.mark.parametrize(
    ("bucket", "expected"),
    [
        (gcs(["allUsers"]), "FAIL"),
        (gcs(["allAuthenticatedUsers"]), "FAIL"),
        (gcs(["user:a@x.example", "allUsers"]), "FAIL"),
        (gcs(["user:a@x.example"], ["allAuthenticatedUsers"]), "FAIL"),
        (gcs(["user:a@x.example", "serviceAccount:s@p.iam.gserviceaccount.com"]), "PASS"),
        (gcs(["group:everyone@x.example"]), "PASS"),
        (gcs(), "PASS"),
        (gcs([]), "PASS"),
        ({"name": "b"}, "CANNOT_SCAN"),
        ({"name": "b", "iam_bindings": ["x"]}, "CANNOT_SCAN"),
        ({"name": "b", "iam_bindings": [{"role": "r", "members": "allUsers"}]}, "CANNOT_SCAN"),
    ],
    ids=lambda v: None,
)
def test_gcs_public_access_matrix(bucket, expected, taken_at):
    assert status_of("GCP-GCS-01", bucket, taken_at) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (True, "PASS"),
        (False, "FAIL"),
        ("true", "CANNOT_SCAN"),
        (None, "CANNOT_SCAN"),
        (1, "CANNOT_SCAN"),
        ("missing", "CANNOT_SCAN"),
    ],
)
def test_gcs_uniform_access_matrix(value, expected, taken_at):
    bucket = {"name": "b"}
    if value != "missing":
        bucket["uniform_bucket_level_access"] = value
    assert status_of("GCP-GCS-02", bucket, taken_at) == expected


# ---------------------------------------------------------------- GCP-VPC-01


def tcp(*ports):
    return [{"IPProtocol": "tcp", "ports": list(ports)}]


@pytest.mark.parametrize(
    ("rule", "expected"),
    [
        (fw(allowed=tcp("22")), "FAIL"),
        (fw(allowed=tcp("3389")), "FAIL"),
        (fw(allowed=tcp("20-25")), "FAIL"),
        (fw(allowed=tcp("0-65535")), "FAIL"),
        (fw(allowed=tcp("80", "22")), "FAIL"),
        (fw(allowed=[{"IPProtocol": "tcp"}]), "FAIL"),
        (fw(allowed=[{"IPProtocol": "all"}]), "FAIL"),
        (fw(allowed=[{"IPProtocol": "udp"}, {"IPProtocol": "tcp", "ports": ["22"]}]), "FAIL"),
        (fw(ranges=["::/0"], allowed=tcp("22")), "FAIL"),
        (fw(ranges=["10.0.0.0/8", "0.0.0.0/0"], allowed=tcp("3389")), "FAIL"),
        (fw(direction="ingress", allowed=tcp("22")), "FAIL"),
        (fw(allowed=tcp("21")), "PASS"),
        (fw(allowed=tcp("23")), "PASS"),
        (fw(allowed=tcp("23-3388")), "PASS"),
        (fw(allowed=tcp("443", "8080")), "PASS"),
        (fw(allowed=[{"IPProtocol": "udp", "ports": ["22"]}]), "PASS"),
        (fw(allowed=[{"IPProtocol": "icmp"}]), "PASS"),
        (fw(ranges=["35.235.240.0/20"], allowed=tcp("22")), "PASS"),
        (fw(ranges=[], allowed=tcp("22")), "PASS"),
        (fw(disabled=True, allowed=[{"IPProtocol": "all"}]), "PASS"),
        (fw(direction="EGRESS", allowed=tcp("22")), "PASS"),
        (fw(disabled="no"), "CANNOT_SCAN"),
        (fw(allowed="tcp"), "CANNOT_SCAN"),
        (fw(allowed=["tcp"]), "CANNOT_SCAN"),
        (fw(allowed=[{"IPProtocol": "tcp", "ports": "22"}]), "CANNOT_SCAN"),
        ({**fw(), "source_ranges": "0.0.0.0/0"}, "CANNOT_SCAN"),
    ],
    ids=lambda v: None,
)
def test_gcp_firewall_matrix(rule, expected, taken_at):
    assert status_of("GCP-VPC-01", rule, taken_at) == expected


# ---------------------------------------------------------------- engine


def test_findings_follow_the_order_of_the_requested_accounts():
    snapshot = {
        "snapshot_taken_at": "2026-11-01T00:00:00Z",
        "accounts": [
            {
                "provider": "gcp",
                "account_id": name,
                "resources": {
                    "gcs_buckets": [
                        {"name": name, "uniform_bucket_level_access": True, "iam_bindings": []}
                    ]
                },
            }
            for name in ("g1", "g2", "g3")
        ],
    }
    findings = scan_snapshot(snapshot, ["g3", "g1"])
    assert [f.account_id for f in findings if f.check_id == "GCP-GCS-02"] == ["g3", "g1"]


def test_accounts_are_scanned_in_parallel():
    snapshot = {
        "snapshot_taken_at": "2026-11-01T00:00:00Z",
        "accounts": [
            {"provider": "gcp", "account_id": f"g{i}", "simulated_latency_ms": 400, "resources": {}}
            for i in range(4)
        ],
    }
    started = time.monotonic()
    scan_snapshot(snapshot, [f"g{i}" for i in range(4)])
    assert (
        time.monotonic() - started < 1.2
    ), "four 400ms accounts should overlap, not run back to back"


def test_parse_utc_requires_offset():
    with pytest.raises(ValueError):
        parse_utc("2026-11-01T00:00:00")
    with pytest.raises(ValueError):
        parse_utc("")
    assert parse_utc("2026-11-01T00:00:00Z").tzinfo is not None
    assert parse_utc("2026-11-01T02:00:00+02:00") == parse_utc("2026-11-01T00:00:00Z")
