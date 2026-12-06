"""Phase 3 access-separation probe E10 (filesystem-permission layer); local only.

Demonstrates one concrete layer of the ADR-002 trust boundary: the web process identity
cannot write into a collector store that it does not own write access to, and the secure web
app config carries no collector chain key. This is the filesystem-permission layer only; full
OS-account separation and the HMAC chain are Phase 4. The probe never touches real data: it
builds a throwaway store under the gitignored runtime/ directory and removes it afterwards.
"""

from datetime import datetime, timezone
import errno
import json
import os
from pathlib import Path
import shutil
import sys

from logguard import create_app

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_CONFIG_TOKENS = ("hmac", "chain", "collector", "key_id", "signing")


def web_config_has_no_collector_key():
    """ADR-002 least privilege: the web trust zone must not hold the collector chain key."""
    app = create_app(lab_mode="secure", instance_path=str((ROOT / "runtime" / "e10-instance").resolve()))
    offenders = []
    for name, value in app.config.items():
        lowered = name.lower()
        if lowered == "secret_key":  # Flask session key, not the collector chain key.
            continue
        if any(token in lowered for token in FORBIDDEN_CONFIG_TOKENS):
            offenders.append(name)
        if isinstance(value, str) and "chain" in value.lower():
            offenders.append(f"{name}=<value>")
    return offenders


def filesystem_write_denied(store):
    """Create a collector-owned record, lock the store read-only, then try to write as web."""
    store.mkdir(parents=True, exist_ok=True)
    record = store / "chain.jsonl"
    record.write_text('{"seq":1,"note":"collector-owned synthetic record"}\n', encoding="utf-8")
    # Emulate the collector trust zone: the store and its record are not writable by the
    # web identity. On a single-user host this is filesystem permissions, not a separate
    # OS account; the stronger separation is deferred to Phase 4 and stated as such.
    record.chmod(0o400)
    store.chmod(0o500)

    attempts = {}
    # 1) Append to the existing collector record (the T1070-style tampering the design blocks).
    try:
        with record.open("a", encoding="utf-8") as handle:
            handle.write("tampered\n")
        attempts["append_existing_record"] = {"denied": False, "errno": None}
    except PermissionError as error:
        attempts["append_existing_record"] = {"denied": True, "errno": errno.errorcode.get(error.errno, error.errno)}
    # 2) Create a new file inside the locked store directory.
    try:
        (store / "injected.jsonl").write_text("x", encoding="utf-8")
        attempts["create_new_file"] = {"denied": False, "errno": None}
    except PermissionError as error:
        attempts["create_new_file"] = {"denied": True, "errno": errno.errorcode.get(error.errno, error.errno)}
    return attempts


def run_experiment():
    output = ROOT / "evidence" / "phase3-e10"
    output.mkdir(parents=True, exist_ok=True)
    runtime = (ROOT / "runtime").resolve()
    store = runtime / "collector-store"
    if store.exists():
        store.chmod(0o700)
        shutil.rmtree(store)

    config_offenders = web_config_has_no_collector_key()

    if os.name != "posix" or hasattr(os, "geteuid") and os.geteuid() == 0:
        result, attempts = "INCONCLUSIVE", {}
        reason = ("Filesystem-permission enforcement is not meaningful here (root or non-POSIX); "
                  "run as a normal user on POSIX, or rely on Phase 4 OS-account separation.")
    else:
        attempts = filesystem_write_denied(store)
        denied = all(step["denied"] for step in attempts.values())
        result = "PASS" if denied and not config_offenders else "FAIL"
        reason = ("Web identity could not write into the locked collector store; secure web "
                  "config holds no collector chain key." if result == "PASS"
                  else "A write succeeded or a collector key leaked into web config.")

    # Clean up the throwaway store and instance so no runtime data is left behind.
    if store.exists():
        store.chmod(0o700)
        for child in store.iterdir():
            child.chmod(0o600)
        shutil.rmtree(store)
    shutil.rmtree(runtime / "e10-instance", ignore_errors=True)

    summary = {
        "experiment_id": "E10",
        "measured_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "python_version": sys.version.split()[0],
        "platform": sys.platform,
        "layer": "filesystem-permission",
        "web_config_collector_key_offenders": config_offenders,
        "write_attempts": attempts,
        "result": result,
        "reason": reason,
        "limits": [
            "Filesystem permissions on a single-user host; not a separate OS account.",
            "Full OS-account/container separation and the HMAC chain are Phase 4.",
            "A store owner (or root) could still modify the store; this probe uses a normal user.",
        ],
    }
    (output / "result.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


if __name__ == "__main__":
    run_experiment()
