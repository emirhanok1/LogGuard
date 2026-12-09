"""Authenticated local intake for the collector trust zone (ADR-002/003/007).

The web application POSTs v1 source events with a bearer intake token. The token identifies the
source; it is not the HMAC chain key, which never leaves this process. Run single-threaded so the
collector stays the single writer."""

import hmac
from pathlib import Path

from flask import Flask, jsonify, request
from jsonschema import ValidationError

from .store import Collector, IntakeConflict

INTAKE_PORT = 5001
INTAKE_TOKEN_PATH = Path("runtime") / "intake.token"  # relative to the repository root


def create_collector_app(store_dir, intake_token, *, checkpoint_dir=None, key_dir=None):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 16384
    collector = Collector(store_dir, checkpoint_dir=checkpoint_dir, key_dir=key_dir)

    @app.post("/ingest")
    def ingest():
        provided = request.headers.get("Authorization", "").removeprefix("Bearer ")
        if not hmac.compare_digest(provided.encode("utf-8"), intake_token.encode("utf-8")):
            return jsonify(error="unauthenticated_source"), 401
        event = request.get_json(silent=True)
        if not isinstance(event, dict):
            return jsonify(error="json_object_required"), 400
        try:
            return jsonify(collector.ingest(event))
        except ValidationError as error:
            return jsonify(error="invalid_event", message=error.message), 400
        except IntakeConflict as error:
            return jsonify(error="intake_conflict", existing_seq=error.existing_seq), 409

    return app
