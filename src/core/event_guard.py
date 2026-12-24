"""Durable event claims. Uncertain executions require review instead of automatic replay."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from .approval_store import ApprovalStore, positive_seconds


def elapsed_seconds(record: dict[str, Any]) -> float:
    try:
        updated = datetime.fromisoformat(record["updated_at"])
        return (datetime.now(UTC) - updated).total_seconds()
    except (KeyError, ValueError, TypeError):
        return float("inf")


def event_identity(event: dict[str, Any]) -> Any:
    """Prefer scoped provider IDs. Preserve finding updates as distinct events."""
    detail = event.get("detail") or {}
    if isinstance(detail, dict) and detail.get("eventID") and event.get("account"):
        return ["cloudtrail", event["account"], event.get("region"), detail["eventID"]]
    if event.get("source") and event.get("account") and event.get("id"):
        return ["eventbridge", event["account"], event["source"], event["id"]]
    return event


def claim_key(identity: Any) -> str:
    payload = json.dumps(identity, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return "event:" + hashlib.sha256(payload.encode()).hexdigest()


class EventGuard:
    def __init__(self, store: ApprovalStore) -> None:
        self.store = store

    def run(self, event: dict[str, Any], process: Callable[[dict[str, Any]], dict[str, Any]]) -> dict[str, Any]:
        if (
            event.get("dry_run")
            or event.get("preview_only")
            or event.get("execution_mode") == "dry_run"
            or str(event.get("approval_action", "")).lower() in {"approve", "reject", "status"}
        ):
            return process(event)
        identity = event_identity(event)
        key = claim_key(identity)
        # An identical delivery may have been claimed before the provider-ID migration.
        legacy = self.store.get(claim_key(event)) if identity is not event else None
        now = datetime.now(UTC).isoformat()
        if legacy or not self.store.create_once(
            {
                "incident_id": key,
                "status": "processing",
                "created_at": now,
                "updated_at": now,
            }
        ):
            record = legacy or self.store.get(key) or {}
            key = record.get("incident_id", key)
            status = record.get("status", "unknown")
            if status == "completed":
                return {"statusCode": 200, "body": {"status": "duplicate", "event_key": key}}
            stalled = elapsed_seconds(record) >= positive_seconds("EXECUTION_TIMEOUT_SECONDS", 900)
            return {
                "statusCode": 503 if status == "processing" and not stalled else 409,
                "body": {
                    "error": "event_in_progress" if status == "processing" and not stalled else "event_requires_review",
                    "event_key": key,
                    "execution_status": "stalled" if status == "processing" and stalled else status,
                },
            }
        try:
            result = process(event)
        except Exception:
            self.store.transition(key, "processing", "failed")
            raise
        status = "completed" if result.get("statusCode", 500) < 400 else "failed"
        if not self.store.transition(key, "processing", status):
            raise RuntimeError("Unable to finalize event claim; inspect its state before retrying")
        return result
