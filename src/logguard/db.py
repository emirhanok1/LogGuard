"""Only this application's marked SQLite databases inside its instance directory."""

from pathlib import Path
import json
import sqlite3
import secrets

import click
from flask import current_app, g
from flask.cli import with_appcontext
from werkzeug.security import generate_password_hash

LAB_USERS = (
    ("lab-user-01", "lab_user", "user", "Lab-User-2026!"),
    ("lab-auditor-01", "lab_auditor", "auditor", "Lab-Auditor-2026!"),
)
MARKER = "logguard-synthetic-lab-v1"


def database_path():
    root = Path(current_app.instance_path).resolve()
    target = (root / f"{current_app.config['LAB_MODE']}.sqlite3").resolve()
    if target.parent != root:
        raise RuntimeError("Database path escaped the application instance directory")
    return target


def initialize_database(path, mode):
    existed = path.exists()
    connection = sqlite3.connect(path)
    try:
        if existed:
            try:
                marker = dict(connection.execute("SELECT key,value FROM lab_meta"))
            except sqlite3.DatabaseError as error:
                raise RuntimeError("Refusing an unmarked existing database") from error
            if marker != {"owner": MARKER, "mode": mode}:
                raise RuntimeError("Database ownership or mode marker mismatch")
            return
        with connection:
            connection.executescript("""
                CREATE TABLE lab_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE lab_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE users (
                    id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('user','auditor')),
                    password_hash TEXT NOT NULL
                );
                CREATE TABLE audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE NOT NULL, actor_id TEXT,
                    event_type TEXT NOT NULL, event_json TEXT NOT NULL
                );
            """)
            connection.executemany("INSERT INTO lab_meta VALUES (?,?)",
                                   [("owner", MARKER), ("mode", mode)])
            connection.execute("INSERT INTO lab_state VALUES ('session_epoch',?)", (secrets.token_hex(16),))
            seed_users(connection)
    finally:
        connection.close()


def seed_users(connection):
    for user_id, username, role, password in LAB_USERS:
        connection.execute("INSERT INTO users VALUES (?,?,?,?)",
                           (user_id, username, role, generate_password_hash(password)))


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(database_path(), timeout=5)
        g.db.row_factory = sqlite3.Row
    return g.db


def close_db(_error=None):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def event_rows(actor_id=None, *, all_actors=False):
    connection = get_db()
    if all_actors:
        rows = connection.execute("SELECT id,event_json FROM audit_logs ORDER BY id DESC").fetchall()
    else:
        rows = connection.execute(
            "SELECT id,event_json FROM audit_logs WHERE actor_id=? ORDER BY id DESC", (actor_id,)
        ).fetchall()
    return [{"id": row["id"], **json.loads(row["event_json"])} for row in rows]


@click.command("reset-lab")
@click.option("--confirm-lab-reset", is_flag=True, help="Explicitly reset only this mode's synthetic data.")
@with_appcontext
def reset_lab(confirm_lab_reset):
    if not confirm_lab_reset:
        raise click.ClickException("Gerekli: --confirm-lab-reset. Yalnızca sentetik laboratuvar verisi sıfırlanır.")
    # Validate the same ownership/mode marker again before deleting any rows.
    path = database_path()
    initialize_database(path, current_app.config["LAB_MODE"])
    connection = get_db()
    with connection:
        connection.execute("DELETE FROM audit_logs")
        connection.execute("DELETE FROM users")
        connection.execute("DELETE FROM sqlite_sequence WHERE name='audit_logs'")
        seed_users(connection)
    # Invalidate sessions whose actor IDs are reused by the fresh seed.
    from .web import new_session_epoch
    new_session_epoch()
    click.echo(f"Sentetik veriler sıfırlandı: {path.name}. Diğer moda dokunulmadı.")


def init_app(app):
    app.teardown_appcontext(close_db)
    app.cli.add_command(reset_lab)
    with app.app_context():
        initialize_database(database_path(), app.config["LAB_MODE"])
