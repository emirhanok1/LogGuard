"""Source event creation. Deliberately mutable local storage for phase 2."""

from datetime import datetime, timezone
from uuid import uuid4

from flask import g

from .db import get_db
from .events import canonical_event_bytes


def record_event(event_type, resource, outcome, *, actor_id=None, commit=True):
    event = {
        "schema_version": 1, "event_id": str(uuid4()),
        "occurred_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "source_id": "web-lab", "request_id": g.request_id,
        "actor_id": actor_id, "event_type": event_type,
        "resource": resource, "outcome": outcome,
    }
    encoded = canonical_event_bytes(event).decode("utf-8")
    connection = get_db()
    cursor = connection.execute(
        "INSERT INTO audit_logs (event_id,actor_id,event_type,event_json) VALUES (?,?,?,?)",
        (event["event_id"], actor_id, event_type, encoded),
    )
    if commit:
        connection.commit()
    return {"id": cursor.lastrowid, **event}
