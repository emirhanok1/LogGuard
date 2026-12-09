"""Phase 4 collector: HMAC chain, idempotent intake, checkpoint and verifier anomalies."""

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import pytest
from jsonschema import ValidationError

from logguard.collector import Collector, IntakeConflict, verify_chain
from logguard.collector.envelope import ZERO_TAG, load_envelope_schema
from logguard.collector.keys import KEY_FILENAME

ROOT = Path(__file__).resolve().parents[1]
KEY = b"synthetic-lab-collector-key-0001"  # test-only key, never a real secret


def make_event(event_type="LOGIN_SUCCEEDED", outcome="SUCCESS", actor_id="lab-user-01", resource="session"):
    return {
        "schema_version": 1, "event_id": str(uuid4()),
        "occurred_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "source_id": "web-lab", "request_id": str(uuid4()),
        "actor_id": actor_id, "event_type": event_type, "resource": resource, "outcome": outcome,
    }


def chain_lines(store):
    return (store / "chain.jsonl").read_text(encoding="utf-8").splitlines()


def write_chain(store, records):
    text = "".join(json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n" for r in records)
    (store / "chain.jsonl").write_text(text, encoding="utf-8")


def test_envelope_schema_packaged_matches_contract():
    assert load_envelope_schema() == json.loads(
        (ROOT / "contracts/envelope-v1.schema.json").read_text(encoding="utf-8"))


def test_chain_builds_with_seq_prev_tag_and_passes_verification(tmp_path):
    collector = Collector(tmp_path, key=KEY)
    receipts = [collector.ingest(make_event()) for _ in range(3)]
    assert [r["seq"] for r in receipts] == [1, 2, 3]
    assert all(r["status"] == "accepted" for r in receipts)

    records = [json.loads(line) for line in chain_lines(tmp_path)]
    assert records[0]["prev_tag"] == ZERO_TAG
    assert records[1]["prev_tag"] == records[0]["tag"]
    assert records[2]["prev_tag"] == records[1]["tag"]
    assert len({r["chain_id"] for r in records}) == 1

    result = verify_chain(tmp_path, KEY)
    assert result["ok"] and result["anomalies"] == []
    assert result["log_last_seq"] == 3
    assert result["checkpoint"] == {"chain_id": records[0]["chain_id"], "seq": 3, "tag": records[2]["tag"]}


def test_collector_rejects_app_supplied_collector_fields(tmp_path):
    collector = Collector(tmp_path, key=KEY)
    event = make_event()
    event["seq"] = 1  # the source must not assign collector-owned fields (ADR-003)
    with pytest.raises(ValidationError):
        collector.ingest(event)
    event = make_event()
    event["tag"] = "client-chosen-tag"
    with pytest.raises(ValidationError):
        collector.ingest(event)


def test_intake_is_idempotent_for_same_id_and_content(tmp_path):
    collector = Collector(tmp_path, key=KEY)
    event = make_event()
    first = collector.ingest(event)
    again = collector.ingest(dict(event))  # same id, same content
    assert first["status"] == "accepted" and again["status"] == "duplicate"
    assert again["seq"] == first["seq"]
    assert len(chain_lines(tmp_path)) == 1  # no new row


def test_same_id_different_content_is_a_conflict(tmp_path):
    collector = Collector(tmp_path, key=KEY)
    event = make_event(outcome="SUCCESS")
    collector.ingest(event)
    clash = dict(event, outcome="FAILURE")  # same id, different content
    with pytest.raises(IntakeConflict) as info:
        collector.ingest(clash)
    assert info.value.event_id == event["event_id"]
    assert len(chain_lines(tmp_path)) == 1


def test_key_is_written_private_and_not_requested_from_the_web(tmp_path):
    collector = Collector(tmp_path)  # no explicit key -> generated inside the collector store
    key_file = tmp_path / KEY_FILENAME
    assert key_file.exists()
    if os.name == "posix":  # Windows has no POSIX mode bits; chmod(0o600) is a no-op there
        assert (key_file.stat().st_mode & 0o077) == 0  # owner-only
    assert len(collector.key_id) == 16
    reopened = Collector(tmp_path)  # stable across restarts
    assert reopened.key_id == collector.key_id


def test_state_persists_across_restart(tmp_path):
    first = Collector(tmp_path, key=KEY)
    first.ingest(make_event())
    first.ingest(make_event())
    reopened = Collector(tmp_path, key=KEY)
    receipt = reopened.ingest(make_event())
    assert receipt["seq"] == 3
    assert verify_chain(tmp_path, KEY)["ok"]


def test_verify_detects_field_tampering_e04(tmp_path):
    collector = Collector(tmp_path, key=KEY)
    for _ in range(3):
        collector.ingest(make_event())
    records = [json.loads(line) for line in chain_lines(tmp_path)]
    records[1]["event"]["outcome"] = "FAILURE"  # change content, keep stored tag
    write_chain(tmp_path, records)

    result = verify_chain(tmp_path, KEY)
    assert not result["ok"]
    hmac_hits = [a for a in result["anomalies"] if a["class"] == "hmac_mismatch"]
    assert hmac_hits and hmac_hits[0]["seq"] == 2


def test_verify_detects_middle_record_removal_e05(tmp_path):
    collector = Collector(tmp_path, key=KEY)
    for _ in range(3):
        collector.ingest(make_event())
    records = [json.loads(line) for line in chain_lines(tmp_path)]
    write_chain(tmp_path, [records[0], records[2]])  # drop seq 2

    result = verify_chain(tmp_path, KEY)
    classes = {a["class"] for a in result["anomalies"]}
    assert "sequence_gap" in classes
    gap = next(a for a in result["anomalies"] if a["class"] == "sequence_gap")
    assert gap["expected"] == 2 and gap["found"] == 3


def test_verify_detects_missing_checkpointed_last_record_e06(tmp_path):
    collector = Collector(tmp_path, key=KEY)
    for _ in range(3):
        collector.ingest(make_event())
    records = [json.loads(line) for line in chain_lines(tmp_path)]
    write_chain(tmp_path, records[:2])  # remove the checkpointed last record (seq 3)

    result = verify_chain(tmp_path, KEY)
    classes = {a["class"] for a in result["anomalies"]}
    assert "missing_checkpointed_record" in classes
    hit = next(a for a in result["anomalies"] if a["class"] == "missing_checkpointed_record")
    assert hit["checkpoint_seq"] == 3 and hit["log_last_seq"] == 2


def test_verify_detects_rollback_to_old_chain_with_current_checkpoint_e07(tmp_path):
    current = tmp_path / "current"
    older = tmp_path / "older"
    live = Collector(current, key=KEY)
    for _ in range(3):
        live.ingest(make_event())
    # A different valid chain (fresh chain_id) is swapped in while the current checkpoint stays.
    substitute = Collector(older, key=KEY)
    for _ in range(3):
        substitute.ingest(make_event())
    (current / "chain.jsonl").write_text((older / "chain.jsonl").read_text(encoding="utf-8"), encoding="utf-8")

    result = verify_chain(current, KEY)
    classes = {a["class"] for a in result["anomalies"]}
    assert "checkpoint_chain_mismatch" in classes


def test_verify_halts_on_truncated_final_line(tmp_path):
    collector = Collector(tmp_path, key=KEY)
    collector.ingest(make_event())
    collector.ingest(make_event())
    with (tmp_path / "chain.jsonl").open("a", encoding="utf-8") as handle:
        handle.write('{"chain_id": "half-written')  # crash mid-write, no newline close
    result = verify_chain(tmp_path, KEY)
    assert result["halted"] and not result["ok"]
    assert result["anomalies"][0]["class"] == "truncated_record"


def test_unreferenced_tail_is_not_an_anomaly(tmp_path):
    collector = Collector(tmp_path, key=KEY)
    collector.ingest(make_event())
    collector.ingest(make_event())
    # Roll the checkpoint back to seq 1 to emulate a tail not yet bound to the reference.
    collector._write_checkpoint({"chain_id": collector.chain_id, "seq": 1,
                                 "tag": json.loads(chain_lines(tmp_path)[0])["tag"]})
    result = verify_chain(tmp_path, KEY)
    assert result["unreferenced_tail"] is True
    assert result["ok"]  # ADR-005: a tail beyond the checkpoint is not, by itself, an attack


def test_checkpoint_and_key_can_live_outside_the_chain_store(tmp_path):
    chain, checkpoint, keys = tmp_path / "chain", tmp_path / "checkpoint", tmp_path / "keys"
    collector = Collector(chain, checkpoint_dir=checkpoint, key_dir=keys)
    for _ in range(3):
        collector.ingest(make_event())
    assert sorted(p.name for p in chain.iterdir()) == ["chain.jsonl"]  # no checkpoint or key here
    assert (checkpoint / "checkpoint.json").exists() and (keys / KEY_FILENAME).exists()
    assert verify_chain(chain, collector.key, checkpoint)["ok"]
    write_chain(chain, [json.loads(line) for line in chain_lines(chain)][:2])  # chain-only actor
    classes = {a["class"] for a in verify_chain(chain, collector.key, checkpoint)["anomalies"]}
    assert "missing_checkpointed_record" in classes
