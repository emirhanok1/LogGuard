"""Collector chain envelope: deterministic bytes and HMAC-SHA256 tag (ADR-003/004).

The tag is computed over the stable JSON bytes of the whole envelope except `tag`. The nested
source event is validated with the shared v1 contract, so collector-only fields (seq, tag, ...)
sent by the web application are rejected there. Constant-time comparison is used for tags.
This is storage integrity, not a general RFC 8785 JCS implementation and not transport auth."""

import hashlib
import hmac
import json
from datetime import datetime
from importlib.resources import files

from jsonschema import Draft202012Validator, FormatChecker, ValidationError

from ..events import canonical_event_bytes, validate_event

ZERO_TAG = "0" * 64


def load_envelope_schema():
    return json.loads(files("logguard.collector").joinpath("envelope-v1.schema.json").read_text(encoding="utf-8"))


def canonical_bytes(value):
    """Stable bytes for the constrained v1 types; sorted keys, no spaces, no NaN, UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _envelope_without_tag(envelope):
    return {key: value for key, value in envelope.items() if key != "tag"}


def compute_tag(key, envelope):
    """HMAC-SHA256 over the canonical bytes of the envelope excluding its tag field."""
    return hmac.new(key, canonical_bytes(_envelope_without_tag(envelope)), hashlib.sha256).hexdigest()


def tags_equal(expected, provided):
    return hmac.compare_digest(str(expected).encode("utf-8"), str(provided).encode("utf-8"))


def event_content_hash(event):
    """Identity for idempotent intake: stable over the validated source event content."""
    return hashlib.sha256(canonical_event_bytes(event)).hexdigest()


def validate_envelope(envelope):
    """Raise ValidationError for a malformed envelope or nested source event."""
    Draft202012Validator(load_envelope_schema(), format_checker=FormatChecker()).validate(envelope)
    validate_event(envelope["event"])
    try:
        datetime.fromisoformat(envelope["received_at"].replace("Z", "+00:00"))
    except ValueError as error:
        raise ValidationError("received_at must contain a valid UTC calendar timestamp") from error
