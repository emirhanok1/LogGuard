import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, ValidationError

from logguard.events import canonical_event_bytes, load_schema, validate_event

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def event():
    return json.loads((ROOT / "examples/source-event.json").read_text(encoding="utf-8"))


def test_contract_is_valid_and_packaged_copy_matches_source():
    schema = load_schema()
    Draft202012Validator.check_schema(schema)
    assert schema == json.loads((ROOT / "contracts/event-v1.schema.json").read_text(encoding="utf-8"))


def test_synthetic_example_is_valid(event):
    validate_event(event)


@pytest.mark.parametrize(
    "field,value",
    [("event_id", "not-a-uuid"), ("occurred_at", "2026-99-99T12:00:00Z"),
     ("occurred_at", "2026-12-02T12:00:00+03:00"), ("event_type", "UNKNOWN"),
     ("occurred_at", "2026-02-30T12:00:00Z"),
     ("occurred_at", "2026-12-02 12:00:00Z"),
     ("schema_version", 2), ("actor_id", ""), ("resource", "x" * 129),
     ("password", "must-never-be-logged"), ("seq", 1), ("tag", "client-tag")],
)
def test_malformed_or_collector_only_fields_are_rejected(event, field, value):
    event[field] = value
    with pytest.raises(ValidationError):
        validate_event(event)


def test_missing_required_identity_is_rejected(event):
    del event["event_id"]
    with pytest.raises(ValidationError):
        validate_event(event)


def test_serialization_is_independent_of_input_key_order(event):
    reverse_order = dict(reversed(list(event.items())))
    assert canonical_event_bytes(event) == canonical_event_bytes(reverse_order)


def test_unicode_and_newlines_roundtrip_without_splitting_jsonl_record(event):
    event["resource"] = "denetim/çığ\nörnek"
    encoded = canonical_event_bytes(event)
    assert b"\n" not in encoded
    assert json.loads(encoded) == event


def test_unauthenticated_actor_can_be_null(event):
    event["actor_id"] = None
    event["event_type"] = "LOGIN_FAILED"
    event["outcome"] = "FAILURE"
    validate_event(event)
