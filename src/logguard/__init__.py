"""Local-only educational audit lab: baseline, vulnerable and secure variants of one web app."""

from datetime import timedelta
from ipaddress import ip_address
from pathlib import Path
import secrets
from uuid import uuid4

from flask import Flask, abort, g, jsonify, render_template, request
from werkzeug.exceptions import HTTPException, SecurityError


def create_app(test_config=None, *, lab_mode="baseline", instance_path=None):
    if lab_mode not in {"baseline", "vulnerable", "secure"}:
        raise ValueError("Unknown lab mode")
    app = Flask(__name__, instance_relative_config=True, instance_path=instance_path)
    app.config.update(
        DEBUG=False, TESTING=False, LAB_MODE=lab_mode,
        MAX_CONTENT_LENGTH=16384, SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_SECURE=False,
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        TRUSTED_HOSTS=["localhost", "127.0.0.1", "[::1]"],
        SESSION_COOKIE_NAME=f"logguard_{lab_mode}",
    )
    if test_config:
        app.config.update(test_config)
    instance = Path(app.instance_path)
    instance.mkdir(parents=True, exist_ok=True)
    if not app.config.get("SECRET_KEY"):
        key_file = instance / "session-secret.txt"
        try:
            with key_file.open("x", encoding="ascii") as handle:
                handle.write(secrets.token_hex(32))
        except FileExistsError:
            pass
        app.config["SECRET_KEY"] = key_file.read_text(encoding="ascii").strip()
        if len(app.config["SECRET_KEY"]) < 64:
            raise RuntimeError("Invalid local session key; inspect the instance directory")

    from . import db, web
    db.init_app(app)

    @app.before_request
    def local_boundary_and_identity():
        try:
            local = ip_address(request.remote_addr or "").is_loopback
        except ValueError:
            local = False
        if not local:
            abort(403, description="Bu laboratuvar yalnızca loopback erişimine açıktır.")
        g.request_id = str(uuid4())
        g.user = web.load_user()

    @app.after_request
    def security_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        return response

    @app.errorhandler(HTTPException)
    def http_error(error):
        if isinstance(error, SecurityError) or web.wants_json():
            return jsonify(error=error.name, message=error.description), error.code
        return render_template("error.html", error=error), error.code

    @app.get("/health")
    def health():
        # The secure variant is the Phase 3 deliverable; baseline and vulnerable stay Phase 2.
        # integrity_verifier is False in every mode: verification runs in the separate collector process.
        return {"status": "ok", "phase": 3 if lab_mode == "secure" else 2, "mode": lab_mode,
                "implementation": "local-audit-lab", "integrity_verifier": False}

    app.register_blueprint(web.bp)
    app.jinja_env.globals["csrf_token"] = web.csrf_token
    return app
