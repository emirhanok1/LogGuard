"""Chain verifier: explainable integrity, sequence, prev_tag and checkpoint anomalies.

Each anomaly names the affected record (or range) and a reason. The verifier never issues an
automatic "this was an attacker" verdict: a missing identity or sequence alone is reported as a
fact for investigation (ADR-005/006). A truncated final JSON line halts verification instead of
being silently repaired. log_last_seq > checkpoint_seq alone is an unreferenced tail, not an
anomaly. All tag comparisons are constant-time."""

import json
from pathlib import Path

from .envelope import ZERO_TAG, compute_tag, tags_equal
from .store import CHAIN_FILENAME, CHECKPOINT_FILENAME


def _anomaly(klass, reason, **fields):
    return {"class": klass, "reason": reason, **fields}


def verify_chain(store_dir, key, checkpoint_dir=None):
    store_dir = Path(store_dir)
    chain_path = store_dir / CHAIN_FILENAME
    checkpoint_path = Path(checkpoint_dir or store_dir) / CHECKPOINT_FILENAME
    anomalies = []

    raw_lines = chain_path.read_text(encoding="utf-8").splitlines() if chain_path.exists() else []
    records = []
    for lineno, raw in enumerate(raw_lines, start=1):
        if not raw.strip():
            continue
        try:
            records.append(json.loads(raw))
        except json.JSONDecodeError:
            anomalies.append(_anomaly("truncated_record", "Bozuk veya yarım JSON satırı; doğrulama durduruldu.", line=lineno))
            return _result(anomalies, None, None, checkpoint_path, halted=True)

    chain_id = records[0]["chain_id"] if records else None
    expected_seq = 1
    prev_tag = ZERO_TAG
    for record in records:
        seq = record.get("seq")
        if seq != expected_seq:
            anomalies.append(_anomaly("sequence_gap", "Sıra beklenenle uyuşmuyor.", expected=expected_seq, found=seq))
        if record.get("prev_tag") != prev_tag:
            anomalies.append(_anomaly("prev_tag_mismatch", "prev_tag bir önceki kaydın etiketine bağlanmıyor.", seq=seq))
        if not tags_equal(compute_tag(key, record), record.get("tag", "")):
            anomalies.append(_anomaly("hmac_mismatch", "HMAC etiketi kayıt içeriğiyle uyuşmuyor.", seq=seq))
        prev_tag = record.get("tag", prev_tag)
        expected_seq = (seq or expected_seq) + 1

    log_last_seq = records[-1]["seq"] if records else 0
    anomalies.extend(_checkpoint_anomalies(checkpoint_path, records, chain_id, log_last_seq))
    return _result(anomalies, chain_id, log_last_seq, checkpoint_path, halted=False)


def _checkpoint_anomalies(checkpoint_path, records, chain_id, log_last_seq):
    if not checkpoint_path.exists():
        return [_anomaly("missing_checkpoint", "Checkpoint dosyası yok; güvenilir referans alınamadı.")]
    checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    found = []
    if chain_id is not None and checkpoint.get("chain_id") != chain_id:
        found.append(_anomaly("checkpoint_chain_mismatch", "Checkpoint farklı bir zincir kimliğine işaret ediyor.",
                              checkpoint_chain_id=checkpoint.get("chain_id"), log_chain_id=chain_id))
    target = next((record for record in records if record.get("seq") == checkpoint.get("seq")), None)
    if target is None:
        if checkpoint.get("seq", 0) > log_last_seq:
            found.append(_anomaly("missing_checkpointed_record",
                                  "Checkpoint'in işaret ettiği sıra kayıtta yok (olası geri alma/silme).",
                                  checkpoint_seq=checkpoint.get("seq"), log_last_seq=log_last_seq))
        else:
            found.append(_anomaly("missing_checkpointed_record",
                                  "Checkpoint'in işaret ettiği sıra kayıtta bulunamadı.",
                                  checkpoint_seq=checkpoint.get("seq")))
    elif not tags_equal(target.get("tag", ""), checkpoint.get("tag", "")):
        found.append(_anomaly("checkpoint_tag_mismatch", "Checkpoint etiketi kayıttaki etiketle uyuşmuyor.",
                              seq=checkpoint.get("seq")))
    return found


def _result(anomalies, chain_id, log_last_seq, checkpoint_path, *, halted):
    checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8")) if checkpoint_path.exists() else None
    unreferenced_tail = bool(checkpoint and log_last_seq and log_last_seq > checkpoint.get("seq", 0))
    return {
        "ok": not anomalies and not halted,
        "halted": halted,
        "chain_id": chain_id,
        "log_last_seq": log_last_seq,
        "checkpoint": checkpoint,
        "unreferenced_tail": unreferenced_tail,  # not an anomaly on its own (ADR-005)
        "anomalies": anomalies,
    }
