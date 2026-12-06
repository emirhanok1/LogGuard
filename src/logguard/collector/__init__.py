"""Phase 4 collector trust zone: HMAC chain, checkpoint and verifier.

This package holds the chain key and store and must stay separate from the web application
(ADR-002). The live web -> collector intake wiring is the Phase 4 integration step (A)."""

from .envelope import ZERO_TAG, compute_tag, event_content_hash, validate_envelope
from .keys import key_id_for, load_or_create_key
from .store import Collector, IntakeConflict
from .verify import verify_chain

__all__ = [
    "Collector", "IntakeConflict", "verify_chain",
    "compute_tag", "event_content_hash", "validate_envelope",
    "load_or_create_key", "key_id_for", "ZERO_TAG",
]
