"""
AWS SOAR — Unified Incident Pipeline
Single processing spine for all security events.

Event → Normalize → Correlate → Score → Decision → Playbook → Execute → Audit
Human approval: REQUIRE_APPROVAL → persist + Slack → resume via approval_action / Slack interactivity
"""

from __future__ import annotations

import logging
import os
import time
from typing import Any

from src.core.approval_store import (
    ApprovalStore,
    MemoryApprovalStore,
    build_pending_record,
    get_approval_store,
    positive_seconds,
)
from src.core.audit_logger import AuditAction, AuditLogger, get_audit_logger
from src.core.event_guard import EventGuard, elapsed_seconds
from src.core.event_normalizer import EventNormalizer, UnifiedIncident
from src.core.metrics import emit_metric
from src.core.policy import PolicyEngine
from src.core.report_generator import ReportGenerator
from src.integrations.slack_notifier import SlackNotifier
from src.ml.threat_classifier import ThreatClassifier
from src.playbooks.registry import PlaybookRegistry

from .correlation_store import correlation_store
from .correlator import IncidentCorrelator

logger = logging.getLogger("aws-soar.pipeline")

_correlator = IncidentCorrelator(store=correlation_store())


class IncidentPipeline:
    """Orchestrates the full incident lifecycle. Handlers delegate here."""

    def __init__(
        self,
        registry: PlaybookRegistry,
        policy: PolicyEngine | None = None,
        audit: AuditLogger | None = None,
        correlator: IncidentCorrelator | None = None,
        approval_store: ApprovalStore | None = None,
        threat_classifier: ThreatClassifier | None = None,
        event_store: ApprovalStore | None = None,
    ) -> None:
        self._registry = registry
        self._policy = policy or PolicyEngine()
        self._audit = audit or get_audit_logger()
        self._correlator = correlator or _correlator
        self._approvals = approval_store or get_approval_store()
        journal = event_store or (
            MemoryApprovalStore(records={}) if isinstance(self._approvals, MemoryApprovalStore) else self._approvals
        )
        self._event_guard = EventGuard(journal)
        self._classifier = threat_classifier or ThreatClassifier()

    def process(self, event_data: dict[str, Any]) -> dict[str, Any]:
        return self._event_guard.run(event_data, self._process_event)

    def _process_event(self, event_data: dict[str, Any]) -> dict[str, Any]:
        # Resume path: Slack button / manual invoke
        action = str(event_data.get("approval_action") or "").lower()
        if action in {"approve", "reject", "status"}:
            if os.getenv("ALLOW_DIRECT_APPROVALS") != "true":
                return {"statusCode": 403, "body": {"error": "direct_approvals_disabled"}}
            return self.resume_approval(
                incident_id=str(event_data.get("incident_id") or ""),
                action=action,
                actor=str(event_data.get("actor") or "api"),
            )

        detail = event_data.get("detail", {})
        resource_hint = str(detail.get("id") or event_data.get("id") or "unknown")

        self._audit.log(
            AuditAction.PLAYBOOK_STARTED,
            resource_id=resource_hint,
            details={"phase": "input", "event_keys": list(event_data.keys())},
        )

        incident = EventNormalizer.normalize(event_data)
        if incident is None:
            self._audit.log(
                AuditAction.PLAYBOOK_FAILED,
                resource_id=resource_hint,
                details={"reason": "normalization_failed"},
                success=False,
            )
            return {"statusCode": 422, "body": {"error": "Unable to normalize event"}}

        incident.raw_event = event_data
        incident.pipeline_options = {
            k: event_data[k] for k in ("dry_run", "preview_only", "execution_mode") if k in event_data
        }

        preview = (
            event_data.get("dry_run") or event_data.get("preview_only") or event_data.get("execution_mode") == "dry_run"
        )
        related = []
        if not preview and incident.timestamp:
            related = self._correlator.correlate(incident)
        incident.related_incidents = [r.incident_id for r in related]

        self._audit.log(
            AuditAction.COLLECT_EVIDENCE,
            resource_id=incident.incident_id,
            details={
                "phase": "correlate",
                "related_count": len(related),
                "related_ids": incident.related_incidents,
            },
        )

        score_result = self._policy.evaluate(incident)
        classification = self._classify(incident)
        score_result = {**score_result, **classification}
        self._emit_decision_metrics(incident)
        self._audit.log(
            AuditAction.SCORING_DECISION,
            resource_id=incident.incident_id,
            details={
                "risk_score": incident.risk_score,
                "decision": incident.decision,
                "anomaly_score": incident.anomaly_score,
                "score_result": score_result,
            },
        )

        if incident.decision == "IGNORE":
            return self._finalize(
                incident,
                {
                    "status": "ignored",
                    "incident_id": incident.incident_id,
                    "decision": incident.decision,
                    "risk_score": incident.risk_score,
                    **classification,
                },
            )

        if incident.decision == "REQUIRE_APPROVAL":
            if not preview:
                self._request_approval(incident, score_result)
            return self._finalize(
                incident,
                {
                    "status": "preview" if preview else "pending_approval",
                    "incident_id": incident.incident_id,
                    "decision": incident.decision,
                    "risk_score": incident.risk_score,
                    **classification,
                },
            )

        if not PolicyEngine.should_execute_playbook(incident.decision):
            return self._finalize(
                incident,
                {
                    "status": "no_action",
                    "incident_id": incident.incident_id,
                    "decision": incident.decision,
                    **classification,
                },
            )

        return self._execute_playbook(incident)

    def resume_approval(self, *, incident_id: str, action: str, actor: str = "unknown") -> dict[str, Any]:
        """Approve or reject a previously pending incident (Slack / API)."""
        if not incident_id:
            return {"statusCode": 400, "body": {"error": "incident_id required"}}

        pending = self._approvals.get(incident_id)
        if not pending:
            return {"statusCode": 404, "body": {"error": "pending_approval_not_found", "incident_id": incident_id}}

        state = pending.get("status")
        if state == "pending" and pending.get("expires_at", 0) <= time.time():
            self._approvals.transition(incident_id, "pending", "expired", actor=actor)
            pending = self._approvals.get(incident_id) or pending
            state = pending.get("status")
        stalled = state == "executing" and elapsed_seconds(pending) >= positive_seconds(
            "EXECUTION_TIMEOUT_SECONDS", 900
        )
        if action.lower() == "status":
            return {
                "statusCode": 200,
                "body": {
                    "incident_id": incident_id,
                    "status": "stalled" if stalled else state,
                    "expires_at": pending.get("expires_at"),
                    "requires_review": stalled or state == "failed",
                },
            }
        if state != "pending":
            return {
                "statusCode": 409,
                "body": {
                    "error": "execution_stalled" if stalled else "invalid_approval_state",
                    "status": pending.get("status"),
                    "incident_id": incident_id,
                },
            }

        action = action.lower()
        if action == "reject":
            if not self._approvals.transition(incident_id, "pending", "rejected", actor=actor):
                return {"statusCode": 409, "body": {"error": "approval_already_claimed"}}
            self._audit.log(
                AuditAction.APPROVAL_DENIED,
                resource_id=incident_id,
                details={"actor": actor},
            )
            return {
                "statusCode": 200,
                "body": {"status": "rejected", "incident_id": incident_id, "actor": actor},
            }

        if action != "approve":
            return {"statusCode": 400, "body": {"error": "action must be approve|reject"}}

        if not self._approvals.transition(incident_id, "pending", "executing", actor=actor, require_unexpired=True):
            return {"statusCode": 409, "body": {"error": "approval_already_claimed"}}
        self._audit.log(
            AuditAction.APPROVAL_GRANTED,
            resource_id=incident_id,
            details={"actor": actor},
        )

        raw_event = dict(pending.get("raw_event") or {})
        snap = pending.get("incident_snapshot") or {}
        try:
            incident = UnifiedIncident.model_validate(snap) if snap else EventNormalizer.normalize(raw_event)
        except Exception:
            self._approvals.transition(incident_id, "executing", "failed", actor=actor)
            raise
        if incident is None:
            self._approvals.transition(incident_id, "executing", "failed", actor=actor)
            return {"statusCode": 422, "body": {"error": "unable_to_rebuild_incident", "incident_id": incident_id}}

        incident.raw_event = raw_event or incident.raw_event
        incident.decision = "AUTO_ISOLATE"
        incident.pipeline_options = dict(incident.pipeline_options or {})
        incident.pipeline_options["approved_by"] = actor

        try:
            result = self._execute_playbook(incident)
        except Exception:
            self._approvals.transition(incident_id, "executing", "failed", actor=actor)
            raise
        body = result.get("body", {})
        completed = result["statusCode"] < 400 and body.get("status") not in {"failed", "no_playbook"}
        final_status = "executed" if completed else "failed"
        self._approvals.transition(incident_id, "executing", final_status, actor=actor)
        return result

    def _execute_playbook(self, incident: UnifiedIncident) -> dict[str, Any]:
        result = self._registry.dispatch(incident)

        if result is None:
            self._audit.log(
                AuditAction.PLAYBOOK_FAILED,
                resource_id=incident.incident_id,
                details={"reason": "no_matching_playbook"},
                success=False,
            )
            return {"statusCode": 200, "body": {"status": "no_playbook", "incident_id": incident.incident_id}}

        success = result is not False and not (isinstance(result, dict) and result.get("status") == "failed")
        self._audit.log(
            AuditAction.PLAYBOOK_COMPLETED if success else AuditAction.PLAYBOOK_FAILED,
            resource_id=incident.incident_id,
            details={"phase": "execute", "result": result if isinstance(result, dict) else {"success": success}},
            success=success,
        )

        enrichment = self._classification_fields(incident)
        if isinstance(result, dict):
            body = {**result, **{k: v for k, v in enrichment.items() if k not in result}}
            self._archive_audit()
            return {"statusCode": 200 if success else 500, "body": self._attach_report(incident, body)}

        if result:
            self._archive_audit()
            executed = {"status": "executed", "incident_id": incident.incident_id, **enrichment}
            return {"statusCode": 200, "body": self._attach_report(incident, executed)}

        return {
            "statusCode": 500,
            "body": {"status": "failed", "incident_id": incident.incident_id, **enrichment},
        }

    def _request_approval(self, incident: UnifiedIncident, score_result: dict[str, Any]) -> None:
        self._audit.log(
            AuditAction.APPROVAL_REQUESTED,
            resource_id=incident.incident_id,
            details={"risk_score": incident.risk_score, "score_result": score_result},
        )
        record = build_pending_record(
            incident_id=incident.incident_id,
            raw_event=incident.raw_event,
            incident_snapshot=incident.model_dump(exclude={"raw_event"}),
            score_result=score_result,
        )
        try:
            if not self._approvals.create_once(record):
                raise RuntimeError("An approval already exists for this incident")
        except Exception as exc:
            logger.error("Failed to persist pending approval: %s", exc)
            raise

        try:
            notifier = SlackNotifier()
            notifier.send_interactive_approval(
                {
                    "incident_id": incident.incident_id,
                    "severity": incident.severity,
                    "title": f"Approval Required: {incident.action or incident.raw_event_type}",
                    "description": score_result.get("summary", "Manual approval required before remediation."),
                    "resource": incident.resource,
                    "risk_score": incident.risk_score,
                    "decision": incident.decision,
                    "anomaly_score": incident.anomaly_score,
                    "mitre_ttps": (incident.threat_classification or {}).get("mitre_ttps")
                    or score_result.get("mitre_ttps")
                    or [],
                    "trace_id": getattr(incident, "trace_id", ""),
                }
            )
        except Exception as exc:
            logger.warning("Approval notification failed (non-fatal): %s", exc)

    def _classify(self, incident: UnifiedIncident) -> dict[str, Any]:
        try:
            payload = incident.model_dump(exclude={"raw_event", "threat_classification"})
            result = self._classifier.predict_threat_severity(payload)
            incident.threat_classification = result
            return self._classification_fields(incident)
        except Exception as exc:
            logger.warning("Threat classification failed (non-fatal): %s", exc)
            return {}

    @staticmethod
    def _classification_fields(incident: UnifiedIncident) -> dict[str, Any]:
        tc = incident.threat_classification or {}
        if not tc and incident.anomaly_score == 0.0:
            return {}
        fields: dict[str, Any] = {"anomaly_score": incident.anomaly_score}
        if tc.get("threat_type"):
            fields["threat_type"] = tc["threat_type"]
        if tc.get("mitre_ttps") is not None:
            fields["mitre_ttps"] = tc.get("mitre_ttps") or []
        if tc.get("confidence") is not None:
            fields["classification_confidence"] = tc["confidence"]
        if tc.get("predicted_severity"):
            fields["predicted_severity"] = tc["predicted_severity"]
        return fields

    def _emit_decision_metrics(self, incident: UnifiedIncident) -> None:
        dims = {"Decision": incident.decision or "UNKNOWN"}
        emit_metric("Decision", 1.0, "Count", dims)
        emit_metric("RiskScore", float(incident.risk_score), "None", dims)
        if incident.decision == "REQUIRE_APPROVAL":
            emit_metric("PendingApproval", 1.0, "Count", dims)
        elif incident.decision == "IGNORE":
            emit_metric("Ignored", 1.0, "Count", dims)

    def _archive_audit(self) -> None:
        bucket = os.environ.get("AUDIT_BUCKET", "").strip()
        if not bucket:
            return
        try:
            self._audit.export_to_s3(bucket)
        except Exception as exc:
            logger.warning("Audit archive failed (non-fatal): %s", exc)

    def _finalize(self, incident: UnifiedIncident, body: dict[str, Any]) -> dict[str, Any]:
        enrichment = self._classification_fields(incident)
        merged = {**enrichment, **body}
        self._audit.log(
            AuditAction.PLAYBOOK_COMPLETED,
            resource_id=incident.incident_id,
            details={"phase": "complete", **merged},
        )
        self._archive_audit()
        return {"statusCode": 200, "body": self._attach_report(incident, merged)}

    def _attach_report(self, incident: UnifiedIncident, body: dict[str, Any]) -> dict[str, Any]:
        """Write a Markdown incident report for high-severity and approval paths."""
        if incident.decision not in {"AUTO_ISOLATE", "REQUIRE_APPROVAL"}:
            return body
        try:
            payload = incident.model_dump(exclude={"raw_event"})
            if body.get("summary"):
                payload["summary"] = body["summary"]
            report = ReportGenerator.generate(payload)
            return {**body, "report_id": report["report_id"], "report_path": report["report_path"]}
        except Exception as exc:
            logger.warning("Incident report failed (non-fatal): %s", exc)
            return body
