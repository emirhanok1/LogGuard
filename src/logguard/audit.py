"""Source event creation in the app's own (mutable) audit store, optionally forwarded to the
separate collector over authenticated local intake. The web app never holds the chain key."""

from datetime import datetime, timezone
import json
import urllib.error
import urllib.request
from uuid import uuid4

from flask import current_app, g

from .db import get_db
from .events import canonical_event_bytes

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # loopback only, no proxy


def record_event(event_type, resource, outcome, *, actor_id=None):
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
    connection.commit()
    forward_event(event)
    return {"id": cursor.lastrowid, **event}


def forward_event(event):
    """Send the event to the collector. A failure is logged visibly but does not block the app;
    such an event exists only in the mutable app store (ADR-007, no durable outbox)."""
    url = current_app.config.get("INTAKE_URL")
    if not url:
        return
    request = urllib.request.Request(url, data=json.dumps(event).encode("utf-8"), method="POST", headers={
        "Content-Type": "application/json", "Authorization": f"Bearer {current_app.config['INTAKE_TOKEN']}",
    })
    try:
        with OPENER.open(request, timeout=3) as response:
            response.read()
    except (urllib.error.URLError, OSError) as error:
        if isinstance(error, urllib.error.HTTPError):
            error.close()  # release the connection: the single-threaded collector waits on it
        current_app.logger.warning("Olay collector'a iletilemedi: %s (%s)", event["event_id"], error)
