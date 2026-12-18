import json
from pathlib import Path

from jsonschema import Draft202012Validator

DATA = Path(__file__).resolve().parents[2] / "data"

SNAPSHOT_SCHEMA = {
    "type": "object",
    "required": ["snapshot_taken_at", "accounts"],
    "properties": {
        "snapshot_taken_at": {"type": "string", "minLength": 1},
        "accounts": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["provider", "account_id", "resources"],
                "properties": {
                    "provider": {"enum": ["aws", "azure", "gcp"]},
                    "account_id": {"type": "string", "minLength": 1},
                    "name": {"type": "string"},
                    "errors": {"type": "object"},
                    "resources": {"type": "object"},
                },
            },
        },
    },
}


def test_shipped_inventories_match_snapshot_schema():
    validator = Draft202012Validator(SNAPSHOT_SCHEMA)
    for name in ("acme_inventory.json", "globex_inventory.json"):
        payload = json.loads((DATA / name).read_text())
        errors = sorted(validator.iter_errors(payload), key=lambda e: e.path)
        assert errors == [], f"{name}: {[e.message for e in errors]}"
