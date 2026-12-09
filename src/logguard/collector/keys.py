"""Collector chain key, kept inside the collector trust zone only (ADR-002/004).

The key never belongs in the web application's configuration. A secret file on a single host
does not protect against a compromise of the collector itself; it enforces the web/collector
separation at the filesystem layer. The key_id is derived from the key, so it leaks nothing."""

import hashlib
from pathlib import Path
import secrets

KEY_FILENAME = "collector.key"


def key_id_for(key):
    return hashlib.sha256(key).hexdigest()[:16]


def load_or_create_key(store_dir, key=None):
    """Return (key_bytes, key_id). With an explicit key (tests), nothing is written to disk."""
    if key is not None:
        key = key if isinstance(key, bytes) else key.encode("utf-8")
        return key, key_id_for(key)
    Path(store_dir).mkdir(parents=True, exist_ok=True)
    path = Path(store_dir) / KEY_FILENAME
    try:
        with path.open("x", encoding="ascii") as handle:
            handle.write(secrets.token_hex(32))
        path.chmod(0o600)
    except FileExistsError:
        pass
    key = bytes.fromhex(path.read_text(encoding="ascii").strip())
    if len(key) < 32:
        raise RuntimeError("Invalid collector key; inspect the collector store")
    return key, key_id_for(key)
