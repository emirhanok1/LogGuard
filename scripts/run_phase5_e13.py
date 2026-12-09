"""Repeatable local experiment E13: false positives in normal use with the collector on; local only.

No attack is performed. Each variant runs 20 normal sessions (user: login, audit view, a denied
report request, logout; auditor: login, report, audit view, logout; every 5th round one failed
login) while every event is forwarded to a separate collector over loopback HTTP. Halfway through
the collector is restarted on the same stores, a normal operational event. Any anomaly reported by
verify/reconcile afterwards counts as a false positive. The web side uses Flask's test client; the
collector is a real local HTTP service. Throwaway data under runtime/."""

from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sys
from threading import Thread
from uuid import uuid4

from werkzeug.serving import make_server

from logguard import create_app
from logguard.collector.keys import load_or_create_key
from logguard.collector.reconcile import reconcile
from logguard.collector.server import create_collector_app

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "synthetic-lab-intake-token-0001"  # test-only source credential, not the chain key
ROUNDS = 20


def source_fingerprint():
    digest = sha256()
    paths = sorted((ROOT / "src").rglob("*")) + sorted((ROOT / "contracts").glob("*.json")) + [Path(__file__).resolve()]
    for path in paths:
        if path.is_file() and path.suffix in {".py", ".html", ".css", ".js", ".json"}:
            digest.update(path.relative_to(ROOT).as_posix().encode("utf-8") + b"\0" + path.read_bytes())
    return digest.hexdigest()


def sign_in(client, username, password):
    token = client.get("/api/csrf").json["csrf_token"]
    response = client.post("/login", json={"username": username, "password": password}, headers={"X-CSRF-Token": token})
    return response.status_code, (response.json or {}).get("csrf_token")


def normal_round(app, index):
    user, auditor = app.test_client(), app.test_client()
    if index % 5 == 0:  # a mistyped password is normal, not an attack
        assert sign_in(user, "lab_user", "wrong-password")[0] == 401
    status, token = sign_in(user, "lab_user", "Lab-User-2026!")
    assert status == 200
    assert user.get("/audit").status_code == 200
    assert user.get("/restricted-report", headers={"Accept": "application/json"}).status_code == 403
    assert user.post("/logout", json={}, headers={"X-CSRF-Token": token}).status_code == 200
    status, token = sign_in(auditor, "lab_auditor", "Lab-Auditor-2026!")
    assert status == 200 and auditor.get("/restricted-report").status_code == 200
    assert auditor.get("/api/audit-logs").status_code == 200
    assert auditor.post("/logout", json={}, headers={"X-CSRF-Token": token}).status_code == 200


def run_variant(mode, base):
    store = base / f"collector-{mode}"
    checkpoint_dir, key_dir = base / f"collector-{mode}.checkpoint", base / f"collector-{mode}.key"

    def start_collector():
        server = make_server("127.0.0.1", 0, create_collector_app(store, TOKEN, checkpoint_dir=checkpoint_dir, key_dir=key_dir))
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread

    def stop_collector(server, thread):
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()

    collector = start_collector()
    app = create_app({"INTAKE_URL": f"http://127.0.0.1:{collector[0].server_port}/ingest", "INTAKE_TOKEN": TOKEN},
                     lab_mode=mode, instance_path=str(base / f"web-{mode}"))
    for index in range(ROUNDS):
        if index == ROUNDS // 2:  # normal restart: the new collector reloads the chain state
            stop_collector(*collector)
            collector = start_collector()
            app.config["INTAKE_URL"] = f"http://127.0.0.1:{collector[0].server_port}/ingest"
        normal_round(app, index)
    stop_collector(*collector)

    result = reconcile(store, load_or_create_key(key_dir)[0], base / f"web-{mode}" / f"{mode}.sqlite3", checkpoint_dir)
    alarms = result["integrity"]["anomalies"] + result["missing_in_app_store"]
    events = len((store / "chain.jsonl").read_text(encoding="utf-8").splitlines())
    return {
        "variant": mode, "rounds": ROUNDS, "collector_restarts": 1, "events_in_chain": events,
        "integrity_ok": result["integrity"]["ok"], "false_positive_alarms": len(alarms),
        "alarm_classes": sorted({a["class"] for a in alarms}),
        "not_in_collector": len(result["not_in_collector"]),
        "pass": not alarms and not result["not_in_collector"] and result["integrity"]["ok"],
    }


def run_experiment():
    output = ROOT / "evidence" / "phase5-e13"
    output.mkdir(parents=True, exist_ok=True)
    base = (ROOT / "runtime" / "e13" / str(uuid4())).resolve()
    if not base.is_relative_to((ROOT / "runtime").resolve()):
        raise RuntimeError("Experiment store escaped the project runtime directory")
    try:
        results = [run_variant("vulnerable", base), run_variant("secure", base)]
    finally:
        shutil.rmtree(ROOT / "runtime" / "e13", ignore_errors=True)

    summary = {
        "experiment_id": "E13",
        "measured_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source_sha256": source_fingerprint(), "python_version": sys.version.split()[0],
        "transport": "Flask test client for the web app; real loopback HTTP collector; synthetic data; fixed test-only intake token",
        "results": results,
        "all_pass": all(item["pass"] for item in results),
        "limits": [
            "A small synthetic normal-use set; no general false-positive rate is claimed.",
            "Normal use here does not include log retention or archiving, which would appear as missing_in_app_store.",
        ],
    }
    (output / "result.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


if __name__ == "__main__":
    run_experiment()
