"""Repeatable local experiment E11: live web -> collector intake, then reconcile; local only.

Runs the E01/E02 request sequence over real loopback HTTP with the collector running as a separate
local HTTP service. Vulnerable variant: the deleted ACCESS_DENIED event is gone from the app store
but the collector still proves it (missing_in_app_store). Secure variant: the deletion is denied,
the denial reaches the collector and reconciliation is clean. Throwaway data under runtime/."""

from contextlib import closing
from datetime import datetime, timezone
from hashlib import sha256
from http.cookiejar import CookieJar
import json
from pathlib import Path
import shutil
import sqlite3
import sys
from threading import Thread
import urllib.error
import urllib.request
from uuid import uuid4

from werkzeug.serving import make_server

from logguard import create_app
from logguard.collector.keys import load_or_create_key
from logguard.collector.reconcile import reconcile
from logguard.collector.server import create_collector_app

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "synthetic-lab-intake-token-0001"  # test-only source credential, not the chain key


def source_fingerprint():
    digest = sha256()
    paths = sorted((ROOT / "src").rglob("*")) + sorted((ROOT / "contracts").glob("*.json")) + [Path(__file__).resolve()]
    for path in paths:
        if path.is_file() and path.suffix in {".py", ".html", ".css", ".js", ".json"}:
            digest.update(path.relative_to(ROOT).as_posix().encode("utf-8") + b"\0" + path.read_bytes())
    return digest.hexdigest()


def serve(app):
    server = make_server("127.0.0.1", 0, app)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def stop(server, thread):
    server.shutdown()
    thread.join(timeout=5)
    server.server_close()


def run_variant(mode, base):
    store = base / f"collector-{mode}"  # same layout as the CLI: checkpoint and key apart
    checkpoint_dir, key_dir = base / f"collector-{mode}.checkpoint", base / f"collector-{mode}.key"
    collector, collector_thread = serve(create_collector_app(store, TOKEN, checkpoint_dir=checkpoint_dir, key_dir=key_dir))
    config = {"INTAKE_URL": f"http://127.0.0.1:{collector.server_port}/ingest", "INTAKE_TOKEN": TOKEN}
    web, web_thread = serve(create_app(config, lab_mode=mode, instance_path=str(base / f"web-{mode}")))
    origin = f"http://127.0.0.1:{web.server_port}"
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()), urllib.request.ProxyHandler({}))

    def request(path, *, method="GET", body=None, csrf=None):
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        if csrf:
            headers["X-CSRF-Token"] = csrf
        try:
            response = opener.open(urllib.request.Request(origin + path, data=data, headers=headers, method=method), timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, json.loads(response.read().decode("utf-8"))

    try:
        _, data = request("/api/csrf")
        _, login = request("/login", method="POST", csrf=data["csrf_token"],
                           body={"username": "lab_user", "password": "Lab-User-2026!"})
        csrf = login["csrf_token"]
        _, denied = request("/restricted-report")
        _, before = request("/api/audit-logs")
        target = next(row for row in before["records"] if row["event_id"] == denied["event_id"])
        delete_status, _ = request(f"/admin/audit-logs/{target['id']}", method="DELETE", csrf=csrf)
        request("/logout", method="POST", csrf=csrf, body={})
    finally:
        stop(web, web_thread)
        stop(collector, collector_thread)

    app_db = base / f"web-{mode}" / f"{mode}.sqlite3"
    with closing(sqlite3.connect(app_db)) as connection:  # close it, or Windows keeps the file locked
        app_count = connection.execute("SELECT count(*) FROM audit_logs WHERE event_id=?", (target["event_id"],)).fetchone()[0]
    result = reconcile(store, load_or_create_key(key_dir)[0], app_db, checkpoint_dir)
    chain_types = [json.loads(line)["event"]["event_type"]
                   for line in (store / "chain.jsonl").read_text(encoding="utf-8").splitlines()]
    missing = [(m["event_id"], m["event_type"]) for m in result["missing_in_app_store"]]

    if mode == "vulnerable":
        expected = "Hedef uygulama deposunda yok; collector karsilastirmasi missing_in_app_store ile gosterir"
        passed = (delete_status == 200 and app_count == 0 and result["integrity"]["ok"]
                  and missing == [(target["event_id"], "ACCESS_DENIED")] and not result["not_in_collector"])
    else:
        expected = "403; hedef korunur; AUDIT_DELETE_DENIED collector'da; karsilastirma temiz"
        passed = (delete_status == 403 and app_count == 1 and result["ok"] and not missing
                  and "AUDIT_DELETE_DENIED" in chain_types and not result["not_in_collector"])
    return {
        "variant": mode, "expected": expected, "target_event_id": target["event_id"],
        "delete_http_status": delete_status, "app_store_target_count": app_count,
        "collector_chain_event_types": chain_types,
        "chain_integrity_ok": result["integrity"]["ok"],
        "chain_store_files": sorted(p.name for p in store.iterdir()),  # no checkpoint or key here
        "missing_in_app_store": result["missing_in_app_store"],
        "not_in_collector": result["not_in_collector"],
        "pass": passed,
    }


def run_experiment():
    output = ROOT / "evidence" / "phase4-e11"
    output.mkdir(parents=True, exist_ok=True)
    base = (ROOT / "runtime" / "e11" / str(uuid4())).resolve()
    if not base.is_relative_to((ROOT / "runtime").resolve()):
        raise RuntimeError("Experiment store escaped the project runtime directory")
    try:
        results = [run_variant("vulnerable", base), run_variant("secure", base)]
    finally:
        shutil.rmtree(ROOT / "runtime" / "e11", ignore_errors=True)

    summary = {
        "experiment_id": "E11",
        "measured_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source_sha256": source_fingerprint(), "python_version": sys.version.split()[0],
        "transport": "Real loopback HTTP: web app and separate collector service; synthetic data; fixed test-only intake token",
        "results": results,
        "all_pass": all(item["pass"] for item in results),
        "limits": [
            "Web and collector run as separate local HTTP services in one test process here; no separate OS accounts.",
            "Detection depends on the event reaching the collector before deletion; events lost before intake are not covered.",
            "Reconcile reports facts for investigation; it gives no automatic attacker verdict.",
        ],
    }
    (output / "result.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


if __name__ == "__main__":
    run_experiment()
