"""Append-only collector chain store with a single writer (ADR-003/004/005).

The collector validates each source event, assigns seq/received_at/chain_id/key_id/prev_tag/tag,
appends one durable JSON Lines record, then updates a separately stored checkpoint, then returns
a receipt. Intake is idempotent by event_id: the same id with the same content returns the prior
receipt without a new row; the same id with different content is a conflict. The web application
never calls this with its own seq/tag — those are collector-assigned and rejected on the source
event by the shared contract. Cross-file atomicity is not assumed; the verifier inspects gaps."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
from uuid import uuid4

from .envelope import ZERO_TAG, compute_tag, event_content_hash, validate_envelope
from .keys import load_or_create_key
from ..events import validate_event

CHAIN_FILENAME = "chain.jsonl"
CHECKPOINT_FILENAME = "checkpoint.json"


class IntakeConflict(Exception):
    """Same event_id already stored with different content (ADR-003 conflict warning)."""

    def __init__(self, event_id, existing_seq):
        super().__init__(f"event_id {event_id} already stored at seq {existing_seq} with different content")
        self.event_id = event_id
        self.existing_seq = existing_seq


def _now_z():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Collector:
    def __init__(self, store_dir, *, key=None, chain_id=None, checkpoint_dir=None, key_dir=None):
        self.store_dir = Path(store_dir)
        self.store_dir.mkdir(parents=True, exist_ok=True)
        self.chain_path = self.store_dir / CHAIN_FILENAME
        # ADR-005: whoever can write the chain must not also rewrite the checkpoint or read the
        # key, so both may live outside the chain store (E12 shows the same-place case).
        checkpoint_dir = Path(checkpoint_dir or self.store_dir)
        checkpoint_dir.mkdir(parents=True, exist_ok=True)
        self.checkpoint_path = checkpoint_dir / CHECKPOINT_FILENAME
        self.key, self.key_id = load_or_create_key(key_dir or self.store_dir, key)
        self._index = {}
        self._last_seq = 0
        self._last_tag = ZERO_TAG
        self.chain_id = None
        self._load_state(chain_id)

    def _load_state(self, chain_id):
        if self.chain_path.exists() and self.chain_path.stat().st_size > 0:
            for raw in self.chain_path.read_text(encoding="utf-8").splitlines():
                record = json.loads(raw)  # the writer's own store is trusted; verify_chain audits it
                self.chain_id = record["chain_id"]
                self._last_seq = record["seq"]
                self._last_tag = record["tag"]
                self._index[record["event"]["event_id"]] = (record["seq"], event_content_hash(record["event"]))
        else:
            self.chain_id = chain_id or str(uuid4())

    def ingest(self, event):
        """Validate, assign the envelope, append durably, update the checkpoint, return a receipt."""
        validate_event(event)  # rejects collector-only fields (seq/tag/...) sent by the source
        content_hash = event_content_hash(event)
        existing = self._index.get(event["event_id"])
        if existing is not None:
            existing_seq, existing_hash = existing
            if existing_hash == content_hash:
                return {"status": "duplicate", "seq": existing_seq, "chain_id": self.chain_id, "key_id": self.key_id}
            raise IntakeConflict(event["event_id"], existing_seq)

        seq = self._last_seq + 1
        envelope = {
            "chain_id": self.chain_id, "key_id": self.key_id, "seq": seq,
            "received_at": _now_z(), "event": event, "prev_tag": self._last_tag,
        }
        envelope["tag"] = compute_tag(self.key, envelope)
        validate_envelope(envelope)

        self._append_durably(envelope)
        self._write_checkpoint({"chain_id": self.chain_id, "seq": seq, "tag": envelope["tag"]})
        self._last_seq = seq
        self._last_tag = envelope["tag"]
        self._index[event["event_id"]] = (seq, content_hash)
        return {"status": "accepted", "seq": seq, "chain_id": self.chain_id, "key_id": self.key_id, "tag": envelope["tag"]}

    def _append_durably(self, envelope):
        line = json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        with self.chain_path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")  # single LF record separator; not part of the HMAC
            handle.flush()
            os.fsync(handle.fileno())

    def _write_checkpoint(self, checkpoint):
        tmp = self.checkpoint_path.with_suffix(".json.tmp")
        with tmp.open("w", encoding="utf-8") as handle:
            json.dump(checkpoint, handle, sort_keys=True, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self.checkpoint_path)  # atomic within one filesystem

    def read_checkpoint(self):
        if not self.checkpoint_path.exists():
            return None
        return json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
