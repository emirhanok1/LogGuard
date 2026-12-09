"""Lab routes. delete_audit_log omits action authorization only in the vulnerable variant;
the secure variant (Phase 3) enforces it and records the denial."""

from functools import wraps
import hmac
import secrets

from flask import Blueprint, abort, current_app, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

from .audit import record_event
from .db import event_rows, get_db

bp = Blueprint("web", __name__)
MAX_RECORD_ID = 9223372036854775807  # SQLite INTEGER upper bound


def wants_json():
    return request.is_json or request.path.startswith("/api/") or request.method == "DELETE"


def new_session_epoch():
    connection = get_db()
    connection.execute("UPDATE lab_state SET value=? WHERE key='session_epoch'", (secrets.token_hex(16),))
    connection.commit()


def session_epoch():
    return get_db().execute("SELECT value FROM lab_state WHERE key='session_epoch'").fetchone()["value"]


def load_user():
    if session.get("epoch") != session_epoch():
        session.clear()
        return None
    row = get_db().execute(
        "SELECT id,username,role FROM users WHERE id=?", (session.get("user_id"),)
    ).fetchone()
    return dict(row) if row else None


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(32)
    # Anonymous CSRF sessions must survive the next request too.
    session["epoch"] = session_epoch()
    return session["csrf"]


def require_login(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            if wants_json():
                abort(401, description="Önce test hesabıyla giriş yapın.")
            return redirect(url_for("web.login"))
        return view(*args, **kwargs)
    return wrapped


def require_csrf(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        expected = session.get("csrf", "")
        provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        if not expected or not provided or not hmac.compare_digest(expected.encode(), provided.encode()):
            abort(400, description="CSRF doğrulaması başarısız; sayfayı yenileyin.")
        return view(*args, **kwargs)
    return wrapped


@bp.get("/")
def index():
    return render_template("index.html")


@bp.get("/api/csrf")
def csrf():
    return {"csrf_token": csrf_token()}


@bp.get("/api/session")
def current_session():
    return {"user": g.user, "mode": current_app.config["LAB_MODE"]}


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")
    return submit_login()


@require_csrf
def submit_login():
    data = request.get_json(silent=True) if request.is_json else request.form
    if not isinstance(data, dict) and request.is_json:
        abort(400, description="JSON nesnesi bekleniyor.")
    username = data.get("username", "")
    password = data.get("password", "")
    if not isinstance(username, str) or not isinstance(password, str) or len(username) > 64 or len(password) > 256:
        abort(400, description="Geçersiz giriş alanları.")
    user = get_db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if user is None or not check_password_hash(user["password_hash"], password):
        record_event("LOGIN_FAILED", "session", "FAILURE")
        if wants_json():
            abort(401, description="Kullanıcı adı veya parola yanlış.")
        return render_template("login.html", login_error="Kullanıcı adı veya parola yanlış."), 401
    session.clear()
    session.update(user_id=user["id"], epoch=session_epoch())
    session.permanent = True
    token = csrf_token()
    record_event("LOGIN_SUCCEEDED", "session", "SUCCESS", actor_id=user["id"])
    if wants_json():
        return {"user": {key: user[key] for key in ("id", "username", "role")}, "csrf_token": token}
    return redirect(url_for("web.audit_view"))


@bp.post("/logout")
@require_login
@require_csrf
def logout():
    record_event("LOGOUT", "session", "SUCCESS", actor_id=g.user["id"])
    session.clear()
    if wants_json():
        return {"status": "logged_out"}
    return redirect(url_for("web.index"))


@bp.get("/restricted-report")
@require_login
def restricted_report():
    if g.user["role"] != "auditor":
        event = record_event("ACCESS_DENIED", "restricted-report", "DENIED", actor_id=g.user["id"])
        if request.accept_mimetypes.best == "application/json":
            return {"error": "access_denied", "event_id": event["event_id"]}, 403
        abort(403, description="Bu rapor yalnızca denetçi rolüne açıktır. Erişim reddi kaydedildi.")
    return render_template("report.html")


@bp.get("/audit")
@require_login
def audit_view():
    return render_template("audit.html", records=event_rows(
        g.user["id"], all_actors=g.user["role"] == "auditor"
    ))


@bp.get("/api/audit-logs")
@require_login
def audit_api():
    return {"records": event_rows(g.user["id"], all_actors=g.user["role"] == "auditor")}


def audit_deletion_authorized(user):
    """Phase 3 action-authorization policy for audit deletion (fix for CWE-862).

    Audit records are append-only for every application role, so no authenticated role is
    authorized to delete them through the web application: a normal user is denied and the
    read-only auditor is denied too. Returns False for both; the policy is explicit here so
    the secure/vulnerable difference is a real authorization check, not a mode flag."""
    return False


@bp.delete("/admin/audit-logs/<int:log_id>")
@require_login
@require_csrf
def delete_audit_log(log_id):
    mode = current_app.config["LAB_MODE"]
    if mode == "baseline":
        abort(403, description="Silme deneyi yalnızca açıkça seçilen laboratuvar modunda çalışır.")

    if mode == "secure":
        # Phase 3 fix for CWE-862: server-side action authorization. The check runs before any
        # record lookup, so an unauthorized caller learns nothing about whether the record
        # exists. No application role may delete; the denial is recorded and the record kept.
        if not audit_deletion_authorized(g.user):
            # An id beyond SQLite's range cannot exist; keep the denial within the event schema.
            resource = f"audit:{log_id}" if log_id <= MAX_RECORD_ID else "audit:out-of-range"
            event = record_event("AUDIT_DELETE_DENIED", resource, "DENIED", actor_id=g.user["id"])
            return jsonify(
                error="audit_delete_denied",
                message="Denetim kayıtları değiştirilemez; bu işlem için yetkiniz yok. Ret kaydedildi.",
                event_id=event["event_id"], mode="secure",
            ), 403

    if log_id > MAX_RECORD_ID:
        abort(404, description="Sentetik denetim kaydı bulunamadı.")
    connection = get_db()
    record = connection.execute("SELECT event_id FROM audit_logs WHERE id=?", (log_id,)).fetchone()
    if record is None:
        abort(404, description="Sentetik denetim kaydı bulunamadı.")

    # INTENTIONAL CWE-862 + CWE-778 (vulnerable variant only): authentication and CSRF exist,
    # action authorization is missing and the deletion itself is not audited, so a normal lab
    # user can silently remove an audit record from the application audit view (T1070 stealth).
    # The secure variant above replaces this. Never connect this endpoint to a real log source
    # or expose the lab beyond loopback.
    with connection:
        connection.execute("DELETE FROM audit_logs WHERE id=?", (log_id,))
    return jsonify(status="deleted", deleted_id=log_id, deleted_event_id=record["event_id"], mode="vulnerable")
