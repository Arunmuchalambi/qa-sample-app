from datetime import datetime, timedelta, timezone

import boto3
import pytest
from app.aws_collector import collect_aws_account
from app.checks import scan_snapshot
from moto import mock_aws

SCAN_TIME = (datetime.now(timezone.utc) + timedelta(days=120)).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture
def aws():
    with mock_aws():
        yield {
            "s3": boto3.client("s3", region_name="us-east-1"),
            "ec2": boto3.client("ec2", region_name="us-east-1"),
            "iam": boto3.client("iam", region_name="us-east-1"),
        }


def scan(aws, account_id="moto-1", with_iam=True):
    snapshot = collect_aws_account(
        s3_client=aws["s3"],
        ec2_client=aws["ec2"],
        iam_client=aws["iam"] if with_iam else None,
        account_id=account_id,
    )
    snapshot["snapshot_taken_at"] = SCAN_TIME
    return snapshot, scan_snapshot(snapshot, [account_id])


def statuses(findings, check_id):
    return {f.resource_id: f.status for f in findings if f.check_id == check_id}


def lock_bucket(s3, name, **overrides):
    config = {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    }
    config.update(overrides)
    s3.create_bucket(Bucket=name)
    s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration=config)


def open_port(ec2, name, port, cidr):
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    group = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=group,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": port,
                "ToPort": port,
                "IpRanges": [{"CidrIp": cidr}],
            }
        ],
    )
    return group


def test_s3_locked_unconfigured_and_partial_buckets(aws):
    lock_bucket(aws["s3"], "locked-bucket")
    lock_bucket(aws["s3"], "partial-bucket", BlockPublicPolicy=False)
    aws["s3"].create_bucket(Bucket="open-bucket")
    _, findings = scan(aws)
    assert statuses(findings, "AWS-S3-01") == {
        "locked-bucket": "PASS",
        "partial-bucket": "FAIL",
        "open-bucket": "FAIL",
    }


def test_security_group_ssh_open_to_world_fails_and_office_cidr_passes(aws):
    bad = open_port(aws["ec2"], "ssh-open", 22, "0.0.0.0/0")
    good = open_port(aws["ec2"], "ssh-office", 22, "198.51.100.0/24")
    web = open_port(aws["ec2"], "web", 443, "0.0.0.0/0")
    _, findings = scan(aws, with_iam=False)
    got = statuses(findings, "AWS-EC2-01")
    assert got[bad] == "FAIL"
    assert got[good] == "PASS"
    assert got[web] == "PASS"


def test_iam_key_age_is_judged_against_the_snapshot_time(aws):
    aws["iam"].create_user(UserName="deploy-bot")
    active = aws["iam"].create_access_key(UserName="deploy-bot")["AccessKey"]["AccessKeyId"]
    aws["iam"].create_user(UserName="ex-vendor")
    inactive = aws["iam"].create_access_key(UserName="ex-vendor")["AccessKey"]["AccessKeyId"]
    aws["iam"].update_access_key(UserName="ex-vendor", AccessKeyId=inactive, Status="Inactive")
    aws["iam"].create_user(UserName="no-keys")

    snapshot, findings = scan(aws)
    users = {u["user_name"]: u for u in snapshot["accounts"][0]["resources"]["iam_users"]}
    assert users["deploy-bot"]["access_keys"][0]["key_id"] == active
    assert users["ex-vendor"]["access_keys"][0]["status"] == "Inactive"
    # moto uses the real clock; the snapshot is 120 days ahead, so the active key is stale.
    assert statuses(findings, "AWS-IAM-01") == {
        "deploy-bot": "FAIL",
        "ex-vendor": "PASS",
        "no-keys": "PASS",
    }


def test_iam_key_created_just_before_the_snapshot_passes(aws):
    aws["iam"].create_user(UserName="fresh-bot")
    aws["iam"].create_access_key(UserName="fresh-bot")
    snapshot = collect_aws_account(
        s3_client=aws["s3"], ec2_client=aws["ec2"], iam_client=aws["iam"], account_id="moto-2"
    )
    findings = scan_snapshot(snapshot, ["moto-2"])
    assert statuses(findings, "AWS-IAM-01") == {"fresh-bot": "PASS"}


def test_without_an_iam_client_the_iam_check_is_not_run(aws):
    lock_bucket(aws["s3"], "lone-bucket")
    snapshot, findings = scan(aws, with_iam=False)
    assert "iam_users" not in snapshot["accounts"][0]["resources"]
    assert [f for f in findings if f.check_id == "AWS-IAM-01"] == []


class DenyingIam:
    """An IAM client whose list call is refused, like a role without iam:ListUsers."""

    def list_users(self):
        raise PermissionError("AccessDenied")


def test_access_denied_on_iam_becomes_one_cannot_scan_and_other_checks_still_run(aws):
    lock_bucket(aws["s3"], "lone-bucket")
    snapshot = collect_aws_account(
        s3_client=aws["s3"], ec2_client=aws["ec2"], iam_client=DenyingIam(), account_id="moto-3"
    )
    snapshot["snapshot_taken_at"] = SCAN_TIME
    assert snapshot["accounts"][0]["errors"] == {"iam_users": "PermissionError"}

    findings = scan_snapshot(snapshot, ["moto-3"])
    iam = [f for f in findings if f.check_id == "AWS-IAM-01"]
    assert [(f.status, f.resource_id) for f in iam] == [("CANNOT_SCAN", None)]
    assert statuses(findings, "AWS-S3-01") == {"lone-bucket": "PASS"}


def test_empty_account_produces_no_findings(aws):
    _, findings = scan(aws)
    assert [f for f in findings if f.check_id in ("AWS-S3-01", "AWS-IAM-01")] == []
