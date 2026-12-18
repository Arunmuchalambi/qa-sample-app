import boto3
from app.aws_collector import collect_aws_account
from app.checks import parse_utc, scan_snapshot
from moto import mock_aws


@mock_aws
def test_moto_public_and_locked_buckets_round_trip():
    s3 = boto3.client("s3", region_name="us-east-1")
    ec2 = boto3.client("ec2", region_name="us-east-1")
    iam = boto3.client("iam", region_name="us-east-1")

    s3.create_bucket(Bucket="locked-bucket")
    s3.put_public_access_block(
        Bucket="locked-bucket",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.create_bucket(Bucket="open-bucket")

    snapshot = collect_aws_account(
        s3_client=s3, ec2_client=ec2, iam_client=iam, account_id="moto-1"
    )
    snapshot["snapshot_taken_at"] = "2026-11-01T00:00:00Z"
    findings = scan_snapshot(snapshot, ["moto-1"])
    by_name = {
        f.resource_id: f.status for f in findings if f.check_id == "AWS-S3-01"
    }
    assert by_name["locked-bucket"] == "PASS"
    assert by_name["open-bucket"] == "FAIL"


@mock_aws
def test_moto_security_group_ipv4_ssh_fails():
    s3 = boto3.client("s3", region_name="us-east-1")
    ec2 = boto3.client("ec2", region_name="us-east-1")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(
        GroupName="ssh-open", Description="ssh", VpcId=vpc
    )
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    snapshot = collect_aws_account(
        s3_client=s3, ec2_client=ec2, account_id="moto-2", region="us-east-1"
    )
    snapshot["snapshot_taken_at"] = "2026-11-01T00:00:00Z"
    findings = scan_snapshot(snapshot, ["moto-2"])
    ssh = [f for f in findings if f.check_id == "AWS-EC2-01" and f.resource_id == sg["GroupId"]]
    assert ssh and ssh[0].status == "FAIL"
    assert parse_utc(snapshot["snapshot_taken_at"]).tzinfo is not None
