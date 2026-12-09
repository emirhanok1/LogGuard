"""Repeatable local integrity experiments E03-E09 for the Phase 4 collector; local only.

Builds throwaway synthetic chains under the gitignored runtime/ directory, applies one defined
tampering per experiment, and records the measured verifier outcome. No external target, no real
data, no real key: a fixed test-only key is used so the evidence is reproducible. Each result
states the measured anomaly classes, not an automatic attacker verdict."""

from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sys
from uuid import uuid4

from logguard.collector import Collector, IntakeConflict, verify_chain

ROOT = Path(__file__).resolve().parents[1]
KEY = b"synthetic-lab-collector-key-0001"  # test-only key, never a real secret


def source_fingerprint():
    digest = sha256()
    paths = sorted((ROOT / "src").rglob("*")) + sorted((ROOT / "contracts").glob("*.json")) + [Path(__file__).resolve()]
    for path in paths:
        if path.is_file() and path.suffix in {".py", ".html", ".css", ".js", ".json"}:
            digest.update(path.relative_to(ROOT).as_posix().encode("utf-8") + b"\0" + path.read_bytes())
    return digest.hexdigest()


def make_event(event_type="LOGIN_SUCCEEDED", outcome="SUCCESS", actor_id="lab-user-01", resource="session"):
    return {
        "schema_version": 1, "event_id": str(uuid4()),
        "occurred_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "source_id": "web-lab", "request_id": str(uuid4()),
        "actor_id": actor_id, "event_type": event_type, "resource": resource, "outcome": outcome,
    }


def lines(store):
    return (store / "chain.jsonl").read_text(encoding="utf-8").splitlines()


def write_lines(store, records):
    text = "".join(json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n" for r in records)
    (store / "chain.jsonl").write_text(text, encoding="utf-8")


def seeded_chain(store, count=3):
    collector = Collector(store, key=KEY)
    for index in range(count):
        collector.ingest(make_event(("LOGIN_SUCCEEDED", "ACCESS_DENIED", "LOGOUT")[index % 3],
                                     ("SUCCESS", "DENIED", "SUCCESS")[index % 3]))
    return collector


def anomaly_classes(result):
    return sorted({a["class"] for a in result["anomalies"]})


def experiments(base):
    out = []

    # E03: normal usage verifies clean.
    store = base / "e03"
    seeded_chain(store)
    result = verify_chain(store, KEY)
    out.append({"id": "E03", "action": "Normal login/erisim/logout olaylari",
                "expected": "Bozulma uyarisi yok", "ok": result["ok"],
                "anomaly_classes": anomaly_classes(result),
                "pass": result["ok"] and not result["anomalies"]})

    # E04: tamper one event field, keep its stored tag.
    store = base / "e04"
    seeded_chain(store)
    records = [json.loads(line) for line in lines(store)]
    records[1]["event"]["outcome"] = "FAILURE"
    write_lines(store, records)
    result = verify_chain(store, KEY)
    out.append({"id": "E04", "action": "Bir olay alanini degistir",
                "expected": "hmac_mismatch", "anomaly_classes": anomaly_classes(result),
                "pass": "hmac_mismatch" in anomaly_classes(result)})

    # E05: remove a middle record.
    store = base / "e05"
    seeded_chain(store)
    records = [json.loads(line) for line in lines(store)]
    write_lines(store, [records[0], records[2]])
    result = verify_chain(store, KEY)
    out.append({"id": "E05", "action": "Ortadan bir kayit cikar",
                "expected": "sequence_gap", "anomaly_classes": anomaly_classes(result),
                "pass": "sequence_gap" in anomaly_classes(result)})

    # E06: remove the checkpointed last record.
    store = base / "e06"
    seeded_chain(store)
    records = [json.loads(line) for line in lines(store)]
    write_lines(store, records[:2])
    result = verify_chain(store, KEY)
    out.append({"id": "E06", "action": "Checkpoint'in kapsadigi son kaydi cikar",
                "expected": "missing_checkpointed_record", "anomaly_classes": anomaly_classes(result),
                "pass": "missing_checkpointed_record" in anomaly_classes(result)})

    # E07: swap in a different valid chain while keeping the current checkpoint.
    store = base / "e07"
    substitute = base / "e07-substitute"
    seeded_chain(store)
    seeded_chain(substitute)
    (store / "chain.jsonl").write_text((substitute / "chain.jsonl").read_text(encoding="utf-8"), encoding="utf-8")
    result = verify_chain(store, KEY)
    out.append({"id": "E07", "action": "Eski/baska gecerli zinciri yukle, guncel checkpoint'i koru",
                "expected": "checkpoint_chain_mismatch", "anomaly_classes": anomaly_classes(result),
                "pass": "checkpoint_chain_mismatch" in anomaly_classes(result)})

    # E08: idempotent resend of the same id and content.
    store = base / "e08"
    collector = Collector(store, key=KEY)
    event = make_event()
    first = collector.ingest(event)
    again = collector.ingest(dict(event))
    out.append({"id": "E08", "action": "Ayni event_id ve icerikle yeniden gonder",
                "expected": "Yeni satir yok, ayni alindi", "first_status": first["status"],
                "resend_status": again["status"], "rows": len(lines(store)),
                "pass": again["status"] == "duplicate" and again["seq"] == first["seq"] and len(lines(store)) == 1})

    # E09: same id, different content.
    store = base / "e09"
    collector = Collector(store, key=KEY)
    event = make_event(outcome="SUCCESS")
    collector.ingest(event)
    try:
        collector.ingest(dict(event, outcome="FAILURE"))
        conflict = False
    except IntakeConflict:
        conflict = True
    out.append({"id": "E09", "action": "Ayni event_id, farkli icerik",
                "expected": "Catisma reddi/uyarisi", "conflict_raised": conflict,
                "rows": len(lines(store)), "pass": conflict and len(lines(store)) == 1})

    # E12: limit demonstration. If the actor who can write the chain can also write the checkpoint
    # (same place), dropping the last record and rolling the checkpoint back is NOT detected.
    # Compare with E06, where the checkpoint is out of reach. Reason for ADR-005 separation.
    store = base / "e12"
    seeded_chain(store)
    records = [json.loads(line) for line in lines(store)]
    write_lines(store, records[:2])
    (store / "checkpoint.json").write_text(json.dumps(
        {"chain_id": records[1]["chain_id"], "seq": 2, "tag": records[1]["tag"]}), encoding="utf-8")
    result = verify_chain(store, KEY)
    out.append({"id": "E12", "action": "Checkpoint zincirle ayni yerde: son kaydi sil ve checkpoint'i geri al",
                "expected": "Tespit edilemez (sinir gosterimi; E06 ile karsilastir)", "ok": result["ok"],
                "anomaly_classes": anomaly_classes(result), "pass": result["ok"] and not result["anomalies"]})

    return out


def run_experiment():
    output = ROOT / "evidence" / "phase4-integrity"
    output.mkdir(parents=True, exist_ok=True)
    base = (ROOT / "runtime" / "phase4" / str(uuid4())).resolve()
    if not base.is_relative_to((ROOT / "runtime").resolve()):
        raise RuntimeError("Experiment store escaped the project runtime directory")
    base.mkdir(parents=True, exist_ok=True)
    try:
        results = experiments(base)
    finally:
        shutil.rmtree(ROOT / "runtime" / "phase4", ignore_errors=True)

    summary = {
        "experiment_set": "E03-E09, E12", "collector_phase": 4,
        "measured_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source_sha256": source_fingerprint(), "python_version": sys.version.split()[0],
        "transport": "Local synthetic chains; fixed test-only key; no external target or real data",
        "results": results,
        "all_pass": all(item["pass"] for item in results),
        "limits": [
            "Synthetic chains and a fixed test key; not a production integrity audit.",
            "An attacker who controls both the chain store and the checkpoint can rewrite a valid chain.",
            "Anomalies name the affected record and reason; no automatic attacker verdict.",
            "E12 'pass' means the expected limit was measured: a same-place checkpoint does not protect.",
            "Live web -> collector intake is measured separately in E11.",
        ],
    }
    (output / "result.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


if __name__ == "__main__":
    run_experiment()
