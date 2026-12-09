"""Compare the verified collector chain with the application's own audit store.

An event the collector accepted but the application store no longer holds is reported as
`missing_in_app_store`: the record removed from the app audit view (E01) is still provable here.
Events the app holds but the collector never received (e.g. written while the collector was down)
are listed as `not_in_collector`. No automatic attacker verdict is given (ADR-006)."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from .store import CHAIN_FILENAME
from .verify import verify_chain


def reconcile(store_dir, key, app_db_path, checkpoint_dir=None):
    integrity = verify_chain(store_dir, key, checkpoint_dir)
    result = {"ok": False, "integrity": integrity, "missing_in_app_store": [], "not_in_collector": []}
    if integrity["halted"]:
        return result
    chain_path = Path(store_dir) / CHAIN_FILENAME
    lines = chain_path.read_text(encoding="utf-8").splitlines() if chain_path.exists() else []
    records = [json.loads(line) for line in lines if line.strip()]

    # Read-only: the verifier must never change the application store it inspects.
    uri = Path(app_db_path).resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        app_ids = {row[0] for row in connection.execute("SELECT event_id FROM audit_logs")}

    for record in records:
        event = record["event"]
        if event["event_id"] not in app_ids:
            result["missing_in_app_store"].append({
                "class": "missing_in_app_store",
                "reason": "Collector'ın kabul ettiği olay uygulama audit deposunda yok (olası silme).",
                "seq": record["seq"],
                **{field: event[field] for field in ("event_id", "event_type", "actor_id", "resource", "occurred_at")},
            })
    result["not_in_collector"] = sorted(app_ids - {record["event"]["event_id"] for record in records})
    result["ok"] = integrity["ok"] and not result["missing_in_app_store"]
    return result
