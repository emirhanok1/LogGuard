import argparse

from . import create_app


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="LogGuard: yerel sentetik audit laboratuvarı")
    variant = parser.add_mutually_exclusive_group()
    variant.add_argument("--vulnerable", action="store_true", help="Eksik yetkilendirme deneyini açıkça etkinleştir")
    variant.add_argument("--secure", action="store_true", help="Faz 3 güvenli sürüm: silme işlemi yetkilendirmeyle reddedilir")
    parser.add_argument("--reset-lab", action="store_true", help="Seçili modun sentetik verisini sıfırla ve çık")
    parser.add_argument("--confirm-lab-reset", action="store_true")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Port 1–65535 aralığında olmalı")
    lab_mode = "vulnerable" if args.vulnerable else "secure" if args.secure else "baseline"
    app = create_app(lab_mode=lab_mode)
    if args.reset_lab:
        result = app.test_cli_runner().invoke(args=["reset-lab"] + (["--confirm-lab-reset"] if args.confirm_lab_reset else []))
        print(result.output, end="")
        raise SystemExit(result.exit_code)
    print(f"LogGuard modu: {app.config['LAB_MODE']}; yalnızca loopback; collector henüz yok.")
    app.run(host="127.0.0.1", port=args.port, debug=False, use_reloader=False)
