"""Shared event validation and deterministic serialization; not a signer."""

import json
from datetime import datetime
from importlib.resources import files

from jsonschema import Draft202012Validator, FormatChecker, ValidationError


def load_schema():
    return json.loads(files("logguard").joinpath("event-v1.schema.json").read_text(encoding="utf-8"))


def validate_event(event):
    """Raise jsonschema.ValidationError for a malformed source event."""
    Draft202012Validator(load_schema(), format_checker=FormatChecker()).validate(event)
    # jsonschema's date-time checker may be absent without optional format extras.
    # The schema restricts syntax; datetime independently verifies calendar values.
    try:
        datetime.fromisoformat(event["occurred_at"].replace("Z", "+00:00"))
    except ValueError as error:
        raise ValidationError("occurred_at must contain a valid UTC calendar timestamp") from error


def canonical_event_bytes(event):
    """Stable bytes for the constrained v1 schema; not general RFC 8785 JCS."""
    validate_event(event)
    return json.dumps(
        event, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")
