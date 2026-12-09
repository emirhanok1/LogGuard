"""Phase 4 integration: web -> authenticated local intake -> collector chain -> reconcile."""

import json
import socket
from threading import Thread
import urllib.error
import urllib.request

import pytest
from werkzeug.serving import make_server

from logguard import create_app
from logguard.collector.keys import load_or_create_key
from logguard.collector.reconcile import reconcile
from logguard.collector.server import create_collector_app

TOKEN = "test-only-intake-token"


@pytest.fixture
def collector(tmp_path):
    store = tmp_path / "collector"
    server = make_server("127.0.0.1", 0, create_collector_app(store, TOKEN))
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield store, f"http://127.0.0.1:{server.server_port}/ingest"
    server.shutdown()
    thread.join(timeout=5)
    server.server_close()


def web_app(tmp_path, mode, url):
    config = {"TESTING": True, "SECRET_KEY": "test-only", "INTAKE_URL": url, "INTAKE_TOKEN": TOKEN}
    return create_app(config, lab_mode=mode, instance_path=str(tmp_path / mode))


def deny_then_delete(app):
    """E01/E02 request sequence; returns (target event_id, delete status)."""
    client = app.test_client()
    token = client.get("/api/csrf").json["csrf_token"]
    token = client.post("/login", json={"username": "lab_user", "password": "Lab-User-2026!"},
                        headers={"X-CSRF-Token": token}).json["csrf_token"]
    target = client.get("/restricted-report", headers={"Accept": "application/json"}).json["event_id"]
    row = next(r for r in client.get("/api/audit-logs").json["records"] if r["event_id"] == target)
    return target, client.delete(f"/admin/audit-logs/{row['id']}", headers={"X-CSRF-Token": token}).status_code


def chain_events(store):
    return [json.loads(line)["event"] for line in (store / "chain.jsonl").read_text(encoding="utf-8").splitlines()]


def test_vulnerable_deletion_is_revealed_by_reconcile(tmp_path, collector):
    store, url = collector
    target, status = deny_then_delete(web_app(tmp_path, "vulnerable", url))
    assert status == 200
    result = reconcile(store, load_or_create_key(store)[0], tmp_path / "vulnerable" / "vulnerable.sqlite3")
    assert result["integrity"]["ok"] and not result["ok"]
    assert [(m["event_id"], m["event_type"]) for m in result["missing_in_app_store"]] == [(target, "ACCESS_DENIED")]
    assert result["not_in_collector"] == []


def test_secure_denial_reaches_collector_and_reconciles_clean(tmp_path, collector):
    store, url = collector
    target, status = deny_then_delete(web_app(tmp_path, "secure", url))
    assert status == 403
    result = reconcile(store, load_or_create_key(store)[0], tmp_path / "secure" / "secure.sqlite3")
    assert result["ok"] and result["missing_in_app_store"] == [] and result["not_in_collector"] == []
    events = chain_events(store)
    assert target in {e["event_id"] for e in events}
    assert "AUDIT_DELETE_DENIED" in {e["event_type"] for e in events}


def test_intake_rejects_unauthenticated_source(collector):
    store, url = collector
    request = urllib.request.Request(url, data=b"{}", method="POST", headers={
        "Content-Type": "application/json", "Authorization": "Bearer wrong-token"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with pytest.raises(urllib.error.HTTPError) as error:
        opener.open(request, timeout=5)
    error.value.close()  # release the connection so the single-threaded collector can stop
    assert error.value.code == 401
    assert not (store / "chain.jsonl").exists()


def test_unreachable_collector_does_not_break_web(tmp_path):
    with socket.socket() as probe:  # a loopback port with nothing listening
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    _, status = deny_then_delete(web_app(tmp_path, "secure", f"http://127.0.0.1:{port}/ingest"))
    assert status == 403  # the app keeps working; those events live only in the mutable app store
