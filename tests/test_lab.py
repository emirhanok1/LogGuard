import json
import sqlite3

import pytest
from werkzeug.security import check_password_hash

from logguard import create_app
from logguard.db import database_path, get_db
from logguard.events import validate_event

CONFIG = {"TESTING": True, "SECRET_KEY": "test-only-key-not-for-real-data"}


@pytest.fixture
def app(tmp_path):
    return create_app(CONFIG, lab_mode="vulnerable", instance_path=str(tmp_path))


@pytest.fixture
def client(app):
    return app.test_client()


def sign_in(client, username="lab_user", password="Lab-User-2026!"):
    token = client.get("/api/csrf").json["csrf_token"]
    return client.post("/login", json={"username": username, "password": password},
                       headers={"X-CSRF-Token": token})


def records(client):
    return client.get("/api/audit-logs").json["records"]


def access_denied_record(client):
    response = client.get("/restricted-report", headers={"Accept": "application/json"})
    assert response.status_code == 403
    return next(row for row in records(client) if row["event_id"] == response.json["event_id"])


def test_seed_passwords_are_hashed_and_not_exposed(app, client):
    with app.app_context():
        row = get_db().execute("SELECT password_hash FROM users WHERE username='lab_user'").fetchone()
        assert row["password_hash"] != "Lab-User-2026!"
        assert check_password_hash(row["password_hash"], "Lab-User-2026!")
    response = sign_in(client)
    assert response.status_code == 200
    assert response.json["user"]["role"] == "user"
    assert "password" not in json.dumps(response.json)
    assert "Lab-User-2026!" not in json.dumps(records(client))


@pytest.mark.parametrize("username,password", [
    ("lab_user", "wrong"), ("unknown", "Lab-User-2026!"),
    ("' OR 1=1 --", "Lab-User-2026!"),
])
def test_invalid_login_is_generic_and_logged_without_input_secrets(app, client, username, password):
    response = sign_in(client, username, password)
    assert response.status_code == 401
    assert response.json["message"] == "Kullanıcı adı veya parola yanlış."
    assert client.get("/api/session").json["user"] is None
    with app.app_context():
        event = json.loads(get_db().execute("SELECT event_json FROM audit_logs").fetchone()[0])
    assert event["event_type"] == "LOGIN_FAILED"
    assert event["actor_id"] is None
    assert password not in json.dumps(event)
    validate_event(event)


def test_login_requires_csrf_even_in_vulnerable_mode(client):
    response = client.post("/login", json={"username": "lab_user", "password": "Lab-User-2026!"})
    assert response.status_code == 400
    assert client.get("/api/session").json["user"] is None


def test_bad_json_body_is_rejected(client):
    token = client.get("/api/csrf").json["csrf_token"]
    response = client.post("/login", json=["not", "an", "object"], headers={"X-CSRF-Token": token})
    assert response.status_code == 400


def test_login_rotates_csrf_and_session_state(client):
    token = client.get("/api/csrf").json["csrf_token"]
    response = client.post("/login", json={"username": "lab_user", "password": "Lab-User-2026!"},
                           headers={"X-CSRF-Token": token})
    assert response.status_code == 200
    assert response.json["csrf_token"] != token
    assert client.post("/logout", json={}, headers={"X-CSRF-Token": token}).status_code == 400


def test_user_is_denied_report_and_server_role_cannot_be_overridden_in_cookie(client):
    sign_in(client)
    with client.session_transaction() as state:
        state["role"] = "auditor"
    target = access_denied_record(client)
    assert target["actor_id"] == "lab-user-01"
    assert target["resource"] == "restricted-report"
    validate_event({key: value for key, value in target.items() if key != "id"})


def test_auditor_reads_report_and_all_events_but_user_reads_only_own(app, client):
    sign_in(client)
    access_denied_record(client)
    auditor = app.test_client()
    assert sign_in(auditor, "lab_auditor", "Lab-Auditor-2026!").status_code == 200
    assert auditor.get("/restricted-report").status_code == 200
    assert {row["actor_id"] for row in records(client)} == {"lab-user-01"}
    assert {row["actor_id"] for row in records(auditor)} == {"lab-user-01", "lab-auditor-01"}


def test_vulnerable_user_silently_deletes_known_event(app, client):
    token = sign_in(client).json["csrf_token"]
    target = access_denied_record(client)
    before = records(client)
    response = client.delete(f"/admin/audit-logs/{target['id']}", headers={"X-CSRF-Token": token})
    assert response.status_code == 200
    assert response.json["deleted_event_id"] == target["event_id"]
    after = records(client)
    delete_types = {"AUDIT_DELETE_REQUESTED", "AUDIT_DELETE_SUCCEEDED"}
    assert target["event_id"] not in {row["event_id"] for row in after}
    assert len(after) == len(before) - 1  # the deletion itself is not audited (CWE-778)
    assert not delete_types & {row["event_type"] for row in after}
    auditor = app.test_client()
    assert sign_in(auditor, "lab_auditor", "Lab-Auditor-2026!").status_code == 200
    auditor_view = records(auditor)
    assert target["event_id"] not in {row["event_id"] for row in auditor_view}
    assert not delete_types & {row["event_type"] for row in auditor_view}
    with app.app_context():
        assert get_db().execute("SELECT 1 FROM audit_logs WHERE event_id=?", (target["event_id"],)).fetchone() is None
    for row in after:
        validate_event({key: value for key, value in row.items() if key != "id"})


@pytest.mark.parametrize("provided", [None, "wrong", "çığ"])
def test_delete_without_valid_csrf_preserves_record(client, provided):
    sign_in(client)
    target = access_denied_record(client)
    headers = {} if provided is None else {"X-CSRF-Token": provided}
    response = client.delete(f"/admin/audit-logs/{target['id']}", headers=headers)
    assert response.status_code == 400
    assert target["event_id"] in {row["event_id"] for row in records(client)}


def test_delete_requires_authenticated_session(client):
    token = client.get("/api/csrf").json["csrf_token"]
    assert client.delete("/admin/audit-logs/1", headers={"X-CSRF-Token": token}).status_code == 401


@pytest.mark.parametrize("log_id", [987654, 10**30])
def test_missing_record_returns_404_without_success_event(client, log_id):
    token = sign_in(client).json["csrf_token"]
    before = records(client)
    response = client.delete(f"/admin/audit-logs/{log_id}", headers={"X-CSRF-Token": token})
    assert response.status_code == 404
    assert records(client) == before


def test_default_mode_does_not_enable_deletion(tmp_path):
    app = create_app(CONFIG, instance_path=str(tmp_path))
    client = app.test_client()
    token = sign_in(client).json["csrf_token"]
    target = access_denied_record(client)
    response = client.delete(f"/admin/audit-logs/{target['id']}", headers={"X-CSRF-Token": token})
    assert response.status_code == 403
    assert target["event_id"] in {row["event_id"] for row in records(client)}
    assert app.config["LAB_MODE"] == "baseline"


@pytest.mark.parametrize("path,method", [("/", "get"), ("/health", "get"), ("/api/audit-logs", "get"), ("/admin/audit-logs/1", "delete")])
def test_non_loopback_requests_are_blocked_even_with_forwarded_header(client, path, method):
    response = getattr(client, method)(path, environ_overrides={"REMOTE_ADDR": "203.0.113.5"},
                                      headers={"X-Forwarded-For": "127.0.0.1"})
    assert response.status_code == 403


def test_untrusted_host_is_rejected(client):
    assert client.get("/health", headers={"Host": "untrusted.example"}).status_code == 400


def test_local_ui_headers_and_session_cookie(client):
    response = client.get("/login")
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert "HttpOnly" in response.headers["Set-Cookie"]
    assert "SameSite=Strict" in response.headers["Set-Cookie"]


def test_logout_records_event_and_clears_session(client):
    token = sign_in(client).json["csrf_token"]
    assert client.post("/logout", json={}, headers={"X-CSRF-Token": token}).status_code == 200
    assert client.get("/api/session").json["user"] is None
    assert client.get("/api/audit-logs").status_code == 401


def test_reset_requires_confirmation_and_leaves_other_mode_untouched(app, client):
    token = sign_in(client).json["csrf_token"]
    target = access_denied_record(client)
    baseline = create_app(CONFIG, instance_path=app.instance_path)
    other = baseline.test_client()
    sign_in(other)
    other_before = records(other)
    assert app.test_cli_runner().invoke(args=["reset-lab"]).exit_code != 0
    assert target["event_id"] in {row["event_id"] for row in records(client)}
    # Another app process uses the same persisted epoch; its reset invalidates old sessions.
    second_app = create_app(CONFIG, lab_mode="vulnerable", instance_path=app.instance_path)
    assert second_app.test_cli_runner().invoke(args=["reset-lab", "--confirm-lab-reset"]).exit_code == 0
    assert client.get("/api/audit-logs").status_code == 401
    assert records(other) == other_before
    sign_in(client)
    assert target["event_id"] not in {row["event_id"] for row in records(client)}


def test_existing_foreign_database_is_not_reset_or_adopted(tmp_path):
    path = tmp_path / "vulnerable.sqlite3"
    with sqlite3.connect(path) as connection:
        connection.execute("CREATE TABLE important_data(value TEXT)")
        connection.execute("INSERT INTO important_data VALUES ('keep-me')")
    with pytest.raises(RuntimeError, match="unmarked"):
        create_app(CONFIG, lab_mode="vulnerable", instance_path=str(tmp_path))
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT value FROM important_data").fetchone()[0] == "keep-me"


def test_baseline_and_vulnerable_databases_are_separate(tmp_path):
    one = create_app(CONFIG, lab_mode="vulnerable", instance_path=str(tmp_path))
    two = create_app(CONFIG, instance_path=str(tmp_path))
    with one.app_context():
        first = database_path()
    with two.app_context():
        second = database_path()
    assert first != second
    assert first.parent == second.parent == tmp_path
