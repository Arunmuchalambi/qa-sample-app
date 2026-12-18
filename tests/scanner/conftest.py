from datetime import datetime, timezone

import pytest

TAKEN_AT = datetime(2026, 11, 1, tzinfo=timezone.utc)


@pytest.fixture
def taken_at():
    return TAKEN_AT


def s3_bucket(name="bucket", **flags):
    block = {
        "block_public_acls": True,
        "ignore_public_acls": True,
        "block_public_policy": True,
        "restrict_public_buckets": True,
    }
    block.update(flags)
    return {"name": name, "region": "us-east-1", "public_access_block": block}


def sg(group_id="sg-1", protocol="tcp", from_port=22, to_port=22, cidrs=None):
    return {
        "group_id": group_id,
        "name": group_id,
        "region": "us-east-1",
        "ingress": [
            {
                "protocol": protocol,
                "from_port": from_port,
                "to_port": to_port,
                "cidrs": cidrs if cidrs is not None else ["0.0.0.0/0"],
            }
        ],
    }
