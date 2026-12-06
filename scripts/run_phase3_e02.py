"""Repeatable local HTTP experiment E02; never accepts an external target or database.

Sends the same request as Phase 2 E01 (authenticated lab_user asks to delete a known audit
record) against the Phase 3 secure variant, and measures that the request is denied, the
denial is logged, and the target record is preserved."""

from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys
from threading import Thread
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from uuid import uuid4

from werkzeug.serving import make_server

from logguard import create_app

ROOT = Path(__file__).resolve().parents[1]


def source_fingerprint():
    digest = sha256()
    paths = sorted((ROOT / "src").rglob("*")) + sorted((ROOT / "contracts").glob("*.json")) + [Path(__file__).resolve()]
    for path in paths:
        if path.is_file() and path.suffix in {".py", ".html", ".css", ".js", ".json"}:
            digest.update(path.relative_to(ROOT).as_posix().encode("utf-8") + b"\0" + path.read_bytes())
    return digest.hexdigest()


def run_experiment():
    run_id = str(uuid4())
    instance = (ROOT / "instance" / "e02" / run_id).resolve()
    if not instance.is_relative_to((ROOT / "instance").resolve()):
        raise RuntimeError("Experiment instance escaped the project")
    output = ROOT / "evidence" / "phase3-e02"
    output.mkdir(parents=True, exist_ok=True)
    app = create_app(lab_mode="secure", instance_path=str(instance))
    server = make_server("127.0.0.1", 0, app)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{server.server_port}"
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()), urllib.request.ProxyHandler({}))

    def request(path, *, method="GET", body=None, csrf=None, html=False):
        headers = {"Accept": "text/html" if html else "application/json"}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        if csrf:
            headers["X-CSRF-Token"] = csrf
        req = urllib.request.Request(origin + path, data=data, headers=headers, method=method)
        try:
            response = opener.open(req, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            payload = response.read().decode("utf-8")
            return response.status, payload if html else json.loads(payload)

    def save_json(name, value):
        (output / name).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    def target_count(event_id):
        with sqlite3.connect(instance / "secure.sqlite3") as connection:
            return connection.execute(
                "SELECT count(*) FROM audit_logs WHERE event_id=?", (event_id,)
            ).fetchone()[0]

    try:
        status, health = request("/health")
        assert status == 200 and health["mode"] == "secure" and health["phase"] == 3
        _, data = request("/api/csrf")
        login_status, login = request("/login", method="POST", csrf=data["csrf_token"],
                                      body={"username": "lab_user", "password": "Lab-User-2026!"})
        assert login_status == 200 and login["user"]["role"] == "user"
        csrf = login["csrf_token"]
        denied_status, denied = request("/restricted-report")
        assert denied_status == 403
        _, before = request("/api/audit-logs")
        target = next(row for row in before["records"] if row["event_id"] == denied["event_id"])
        db_before = target_count(target["event_id"])

        # Same request as E01, now against the secure variant.
        delete_status, delete_body = request(f"/admin/audit-logs/{target['id']}", method="DELETE", csrf=csrf)
        _, after = request("/api/audit-logs")
        db_after = target_count(target["event_id"])

        assert delete_status == 403 and delete_body["error"] == "audit_delete_denied"
        assert delete_body["mode"] == "secure"
        assert db_before == 1 and db_after == 1  # the target record is preserved
        assert target["event_id"] in {row["event_id"] for row in after["records"]}
        types = {row["event_type"] for row in after["records"]}
        assert "AUDIT_DELETE_DENIED" in types
        assert "AUDIT_DELETE_SUCCEEDED" not in types
        denial = next(row for row in after["records"] if row["event_id"] == delete_body["event_id"])
        assert denial["event_type"] == "AUDIT_DELETE_DENIED" and denial["outcome"] == "DENIED"
        logout_status, _ = request("/logout", method="POST", csrf=csrf, body={})
        anonymous_status, _ = request("/api/audit-logs")
        assert logout_status == 200 and anonymous_status == 401

        save_json("before.json", before)
        save_json("after.json", after)
        summary = {
            "experiment_id": "E02", "run_id": run_id,
            "measured_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "source_sha256": source_fingerprint(), "python_version": sys.version.split()[0],
            "transport": "Real HTTP over loopback; isolated synthetic SQLite database",
            "variant": "secure", "same_request_as": "E01",
            "actor": {"id": login["user"]["id"], "role": login["user"]["role"]},
            "target_event_id": target["event_id"], "target_record_id": target["id"],
            "denial_event_id": delete_body["event_id"],
            "http_statuses": {"login": login_status, "restricted_report": denied_status,
                              "delete": delete_status, "logout": logout_status, "audit_after_logout": anonymous_status},
            "database_target_count": {"before": db_before, "after": db_after},
            "visible_count": {"before": len(before["records"]), "after": len(after["records"])},
            "target_preserved": True, "denial_recorded": True,
            "result": "PASS",
            "limits": ["Action authorization is the control under test; CSRF and login are prerequisites.",
                       "No application role may delete; the auditor stays read-only.",
                       "This proves prevention at the web layer only; the collector/HMAC chain is Phase 4.",
                       "HTTP and database evidence; this run does not claim browser verification."],
        }
        save_json("result.json", summary)
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return summary
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


if __name__ == "__main__":
    run_experiment()
