"""Repeatable local HTTP experiment; never accepts an external target or database."""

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
    instance = (ROOT / "instance" / "e01" / run_id).resolve()
    if not instance.is_relative_to((ROOT / "instance").resolve()):
        raise RuntimeError("Experiment instance escaped the project")
    output = ROOT / "evidence" / "phase2-e01"
    output.mkdir(parents=True, exist_ok=True)
    app = create_app(lab_mode="vulnerable", instance_path=str(instance))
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

    try:
        status, health = request("/health")
        assert status == 200 and health["mode"] == "vulnerable"
        _, data = request("/api/csrf")
        login_status, login = request("/login", method="POST", csrf=data["csrf_token"],
                                      body={"username": "lab_user", "password": "Lab-User-2026!"})
        assert login_status == 200 and login["user"]["role"] == "user"
        csrf = login["csrf_token"]
        denied_status, denied = request("/restricted-report")
        assert denied_status == 403
        _, before = request("/api/audit-logs")
        target = next(row for row in before["records"] if row["event_id"] == denied["event_id"])
        with sqlite3.connect(instance / "vulnerable.sqlite3") as connection:
            db_before = connection.execute("SELECT count(*) FROM audit_logs WHERE event_id=?", (target["event_id"],)).fetchone()[0]
        delete_status, deleted = request(f"/admin/audit-logs/{target['id']}", method="DELETE", csrf=csrf)
        _, after = request("/api/audit-logs")
        with sqlite3.connect(instance / "vulnerable.sqlite3") as connection:
            db_after = connection.execute("SELECT count(*) FROM audit_logs WHERE event_id=?", (target["event_id"],)).fetchone()[0]
        assert delete_status == 200 and deleted["deleted_event_id"] == target["event_id"]
        assert db_before == 1 and db_after == 0
        assert target["event_id"] not in {row["event_id"] for row in after["records"]}
        types = {row["event_type"] for row in after["records"]}
        assert {"AUDIT_DELETE_REQUESTED", "AUDIT_DELETE_SUCCEEDED"} <= types
        logout_status, _ = request("/logout", method="POST", csrf=csrf, body={})
        anonymous_status, _ = request("/api/audit-logs")
        assert logout_status == 200 and anonymous_status == 401
        save_json("before.json", before)
        save_json("after.json", after)
        summary = {
            "experiment_id": "E01", "run_id": run_id,
            "measured_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "source_sha256": source_fingerprint(), "python_version": sys.version.split()[0],
            "transport": "Real HTTP over loopback; isolated synthetic SQLite database",
            "actor": {"id": login["user"]["id"], "role": login["user"]["role"]},
            "target_event_id": target["event_id"], "target_record_id": target["id"],
            "http_statuses": {"login": login_status, "restricted_report": denied_status,
                              "delete": delete_status, "logout": logout_status, "audit_after_logout": anonymous_status},
            "database_target_count": {"before": db_before, "after": db_after},
            "visible_count": {"before": len(before["records"]), "after": len(after["records"])},
            "deletion_trace_remaining": True,
            "result": "PASS",
            "limits": ["Only the target audit record disappeared; deletion traces remain.",
                       "No collector, HMAC or secure variant was tested.",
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
