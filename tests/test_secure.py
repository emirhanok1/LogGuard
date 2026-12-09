"""Phase 3 secure variant: action authorization denies audit deletion and records it.

The target record must survive, the denial must be a logged AUDIT_DELETE_DENIED event, and
the control under test is action authorization, not authentication, CSRF or the mode flag."""

import pytest

from logguard import create_app
from logguard.db import database_path, get_db
from logguard.events import validate_event

CONFIG = {"TESTING": True, "SECRET_KEY": "test-only-key-not-for-real-data"}


@pytest.fixture
def app(tmp_path):
    return create_app(CONFIG, lab_mode="secure", instance_path=str(tmp_path))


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


def test_secure_user_delete_is_denied_recorded_and_record_preserved(app, client):
    token = sign_in(client).json["csrf_token"]
    target = access_denied_record(client)
    before = records(client)

    response = client.delete(f"/admin/audit-logs/{target['id']}", headers={"X-CSRF-Token": token})

    assert response.status_code == 403
    assert response.json["error"] == "audit_delete_denied"
    assert response.json["mode"] == "secure"
    denial_event_id = response.json["event_id"]

    after = records(client)
    # The target survives in both the view and the database.
    assert target["event_id"] in {row["event_id"] for row in after}
    with app.app_context():
        assert get_db().execute(
            "SELECT 1 FROM audit_logs WHERE event_id=?", (target["event_id"],)
        ).fetchone() is not None
    # The denial is a real, schema-valid logged event; no SUCCEEDED event exists.
    types = {row["event_type"] for row in after}
    assert "AUDIT_DELETE_DENIED" in types
    assert "AUDIT_DELETE_SUCCEEDED" not in types
    assert denial_event_id in {row["event_id"] for row in after}
    assert len(after) == len(before) + 1  # exactly one new event: the denial
    for row in after:
        validate_event({key: value for key, value in row.items() if key != "id"})


def test_secure_auditor_is_also_denied_deletion(app, client):
    # The auditor is a read-only role: it reads every synthetic event but still cannot delete.
    token = sign_in(client, "lab_auditor", "Lab-Auditor-2026!").json["csrf_token"]
    target = next(row for row in records(client) if row["event_type"] == "LOGIN_SUCCEEDED")

    response = client.delete(f"/admin/audit-logs/{target['id']}", headers={"X-CSRF-Token": token})

    assert response.status_code == 403
    assert response.json["error"] == "audit_delete_denied"
    assert target["event_id"] in {row["event_id"] for row in records(client)}


@pytest.mark.parametrize("log_id", [987654, 10 ** 30, 10 ** 130])
def test_secure_denial_does_not_leak_record_existence(client, log_id):
    # Authorization is checked before any lookup, so a missing id is denied (403), not 404.
    token = sign_in(client).json["csrf_token"]
    before = records(client)
    response = client.delete(f"/admin/audit-logs/{log_id}", headers={"X-CSRF-Token": token})
    assert response.status_code == 403
    assert response.json["error"] == "audit_delete_denied"
    assert "AUDIT_DELETE_DENIED" in {row["event_type"] for row in records(client)}
    assert {row["event_id"] for row in before} <= {row["event_id"] for row in records(client)}


@pytest.mark.parametrize("provided", [None, "wrong"])
def test_secure_delete_still_requires_csrf_before_authorization(client, provided):
    # CSRF stays a prerequisite; a CSRF failure is 400 and must not emit a denial event.
    sign_in(client)
    target = access_denied_record(client)
    headers = {} if provided is None else {"X-CSRF-Token": provided}
    response = client.delete(f"/admin/audit-logs/{target['id']}", headers=headers)
    assert response.status_code == 400
    assert "AUDIT_DELETE_DENIED" not in {row["event_type"] for row in records(client)}


def test_secure_delete_requires_authenticated_session(client):
    token = client.get("/api/csrf").json["csrf_token"]
    assert client.delete("/admin/audit-logs/1", headers={"X-CSRF-Token": token}).status_code == 401


def test_secure_health_reports_phase_three_without_integrity_claim(client):
    body = client.get("/health").json
    assert body["phase"] == 3
    assert body["mode"] == "secure"
    assert body["integrity_verifier"] is False


def test_secure_database_is_separate_from_other_modes(tmp_path):
    paths = {}
    for mode in ("baseline", "vulnerable", "secure"):
        app = create_app(CONFIG, lab_mode=mode, instance_path=str(tmp_path))
        with app.app_context():
            paths[mode] = database_path()
    assert len({str(path) for path in paths.values()}) == 3
    assert paths["secure"].name == "secure.sqlite3"
    assert all(path.parent == tmp_path for path in paths.values())


def test_web_config_holds_no_collector_or_hmac_key(app):
    # Least-privilege check for ADR-002: the web trust zone must not carry the collector's
    # chain key or any collector store handle. The collector itself is Phase 4.
    forbidden = ("hmac", "chain", "collector", "key_id", "signing")
    for name, value in app.config.items():
        lowered = name.lower()
        if lowered == "secret_key":  # Flask's own session key is not the collector chain key.
            continue
        assert not any(token in lowered for token in forbidden), name
        if isinstance(value, str):
            assert "chain" not in value.lower()


def test_unknown_lab_mode_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        create_app(CONFIG, lab_mode="superuser", instance_path=str(tmp_path))


def test_secure_audit_page_offers_the_same_delete_button_and_server_refuses(app, client):
    # Hiding a button is not authorization: the secure UI sends the same request and the server denies.
    token = sign_in(client).json["csrf_token"]
    target = access_denied_record(client)
    page = client.get("/audit").text
    assert f'data-delete-url="/admin/audit-logs/{target["id"]}"' in page
    response = client.delete(f"/admin/audit-logs/{target['id']}", headers={"X-CSRF-Token": token})
    assert response.status_code == 403 and "yetkiniz yok" in response.json["message"]


def test_baseline_audit_page_has_no_delete_button(tmp_path):
    client = create_app(CONFIG, instance_path=str(tmp_path)).test_client()
    sign_in(client)
    assert "data-delete-url" not in client.get("/audit").text
