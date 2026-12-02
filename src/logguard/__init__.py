"""Phase 1 scaffold; no attack or integrity implementation yet."""

from flask import Flask


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(DEBUG=False, TESTING=False)
    if test_config:
        app.config.update(test_config)

    @app.get("/")
    def index():
        return (
            "<!doctype html><html lang='tr'><meta charset='utf-8'>"
            "<title>LogGuard</title><main><h1>LogGuard</h1>"
            "<p>Faz 1: Başlangıç iskeleti çalışıyor.</p>"
            "<p>Kimlik doğrulama, deney senaryosu ve bütünlük doğrulayıcı "
            "henüz uygulanmadı.</p></main></html>"
        )

    @app.get("/health")
    def health():
        return {"status": "ok", "phase": 1, "implementation": "scaffold"}

    return app
