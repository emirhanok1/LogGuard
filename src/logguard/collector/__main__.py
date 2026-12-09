"""python -m logguard.collector: run the local collector, or reconcile its chain with an app database."""

import argparse
import json
from pathlib import Path
import secrets

from .keys import KEY_FILENAME, load_or_create_key
from .reconcile import reconcile
from .server import INTAKE_PORT, INTAKE_TOKEN_PATH, create_collector_app


def intake_token():
    """Source credential shared with the web app; it is not the HMAC chain key."""
    INTAKE_TOKEN_PATH.parent.mkdir(parents=True, exist_ok=True)
    try:
        with INTAKE_TOKEN_PATH.open("x", encoding="ascii") as handle:
            handle.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    return INTAKE_TOKEN_PATH.read_text(encoding="ascii").strip()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="LogGuard collector: HMAC zinciri ve yerel olay alımı")
    parser.add_argument("--store", default="runtime/collector", help="Zincir deposu (her laboratuvar modu için ayrı)")
    parser.add_argument("--reconcile", metavar="APP_DB", help="Zinciri doğrula, uygulama SQLite deposuyla karşılaştır ve çık")
    args = parser.parse_args()
    # ADR-005: checkpoint and key live apart from the chain; in a deployment these would sit on
    # different accounts or volumes, here they are sibling folders.
    checkpoint_dir, key_dir = f"{args.store}.checkpoint", f"{args.store}.key"
    if args.reconcile:
        if not (Path(key_dir) / KEY_FILENAME).exists():
            parser.error(f"Collector deposu bulunamadı: {args.store}")
        key, _ = load_or_create_key(key_dir)
        result = reconcile(args.store, key, args.reconcile, checkpoint_dir)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        raise SystemExit(0 if result["ok"] else 1)
    app = create_collector_app(args.store, intake_token(), checkpoint_dir=checkpoint_dir, key_dir=key_dir)
    print(f"LogGuard collector: http://127.0.0.1:{INTAKE_PORT}/ingest; zincir: {Path(args.store).resolve()}; "
          f"checkpoint: {checkpoint_dir}; anahtar: {key_dir}; tek yazıcı.")
    app.run(host="127.0.0.1", port=INTAKE_PORT, debug=False, use_reloader=False, threaded=False)
