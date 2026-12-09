import argparse
from pathlib import Path

from . import create_app
from .collector.server import INTAKE_PORT, INTAKE_TOKEN_PATH


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="LogGuard: yerel sentetik audit laboratuvarı")
    variant = parser.add_mutually_exclusive_group()
    variant.add_argument("--vulnerable", action="store_true", help="Eksik yetkilendirme deneyini açıkça etkinleştir")
    variant.add_argument("--secure", action="store_true", help="Faz 3 güvenli sürüm: silme işlemi yetkilendirmeyle reddedilir")
    parser.add_argument("--collector", action="store_true", help="Olayları yerel collector'a ilet (önce: python -m logguard.collector)")
    parser.add_argument("--reset-lab", action="store_true", help="Seçili modun sentetik verisini sıfırla ve çık")
    parser.add_argument("--confirm-lab-reset", action="store_true")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Port 1–65535 aralığında olmalı")
    lab_mode = "vulnerable" if args.vulnerable else "secure" if args.secure else "baseline"
    config = None
    if args.collector:
        if not INTAKE_TOKEN_PATH.exists():
            parser.error("Önce collector'ı başlatın: python -m logguard.collector")
        # Only the source intake token; the HMAC chain key stays in the collector process.
        config = {"INTAKE_URL": f"http://127.0.0.1:{INTAKE_PORT}/ingest",
                  "INTAKE_TOKEN": INTAKE_TOKEN_PATH.read_text(encoding="ascii").strip()}
    app = create_app(config, lab_mode=lab_mode)
    if args.reset_lab:
        result = app.test_cli_runner().invoke(args=["reset-lab"] + (["--confirm-lab-reset"] if args.confirm_lab_reset else []))
        print(result.output, end="")
        raise SystemExit(result.exit_code)
    database = Path(app.instance_path) / f"{lab_mode}.sqlite3"
    print(f"LogGuard modu: {lab_mode}; yalnızca loopback; collector iletimi: {'açık' if args.collector else 'kapalı'}; "
          f"veritabanı: {database}")
    app.run(host="127.0.0.1", port=args.port, debug=False, use_reloader=False)
