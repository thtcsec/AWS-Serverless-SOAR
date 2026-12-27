"""
AWS SOAR — Policy Engine
Central scoring and decision gate for the incident pipeline.
"""

from __future__ import annotations

import logging
import math
import os
from typing import Any

from src.core.event_normalizer import UnifiedIncident
from src.integrations.anomaly_detector import AnomalyDetector
from src.integrations.intel import ThreatIntelService
from src.integrations.scoring import ScoringEngine

from .correlator import event_time, keys, scope

logger = logging.getLogger("aws-soar.policy")

RISKY_IAM_ACTIONS = [
    "CreateUser",
    "CreateAccessKey",
    "AddUserToGroup",
    "AttachUserPolicy",
    "AttachRolePolicy",
    "CreateRole",
]

_EVALUATE_TYPES = {"S3CloudTrailEvent"}


class PolicyEngine:
    """Score incidents and produce a policy decision before playbook execution."""

    def __init__(
        self,
        intel_service: ThreatIntelService | None = None,
        scoring_engine: ScoringEngine | None = None,
        anomaly_detector: AnomalyDetector | None = None,
    ) -> None:
        self._intel = intel_service or ThreatIntelService()
        self._scoring = scoring_engine or ScoringEngine()
        self._anomaly = anomaly_detector or AnomalyDetector.configured()

    def evaluate(self, incident: UnifiedIncident) -> dict[str, Any]:
        if incident.raw_event_type in _EVALUATE_TYPES and not self._review_reason(incident):
            return self._evaluate_s3(incident)
        if incident.raw_event_type == "IAMCloudTrailEvent":
            return self._evaluate_iam(incident)
        if incident.raw_event_type == "GuardDutyFinding":
            return self._evaluate_guardduty(incident)
        return self._evaluate_default(incident)

    def _evaluate_guardduty(self, incident: UnifiedIncident) -> dict[str, Any]:
        detail = incident.raw_event.get("detail", {})
        severity_val = float(detail.get("severity", 0))
        if severity_val >= 7:
            base_severity = 10.0
        elif severity_val >= 4:
            base_severity = 8.0
        elif severity_val >= 2:
            base_severity = 5.0
        else:
            base_severity = 2.0

        intel_report: dict[str, Any] = {}
        source_ip = incident.source_ip
        if not source_ip:
            source_ip = self._extract_guardduty_ip(incident.raw_event)
            incident.source_ip = source_ip or incident.source_ip

        if source_ip:
            intel_report = self._intel.get_ip_report(source_ip)
            incident.intel_summary = intel_report

        return self._score_with_anomaly(incident, intel_report, base_severity)

    def _evaluate_iam(self, incident: UnifiedIncident) -> dict[str, Any]:
        caller_ip = incident.source_ip
        action = incident.action
        intel_report: dict[str, Any] = {}

        base_risk = 6.0 if any(a in action for a in RISKY_IAM_ACTIONS) else 4.0
        if caller_ip and not caller_ip.endswith(".amazonaws.com"):
            base_risk += 2.0
        ts = event_time(incident.timestamp)
        if ts and (ts.hour >= 23 or ts.hour <= 5):
            base_risk += 2.0
        base_risk = min(base_risk, 10.0)

        if caller_ip and not caller_ip.endswith(".amazonaws.com"):
            intel_report = self._intel.get_ip_report(caller_ip)
            incident.intel_summary = intel_report

        return self._score_with_anomaly(incident, intel_report, base_risk)

    @staticmethod
    def _preview(incident: UnifiedIncident) -> bool:
        opts = incident.pipeline_options
        return bool(opts.get("dry_run") or opts.get("preview_only") or opts.get("execution_mode") == "dry_run")

    def _evaluate_s3(self, incident: UnifiedIncident) -> dict[str, Any]:
        result = {
            "risk_score": 0.0,
            "decision": "EVALUATE" if self._preview(incident) else "REQUIRE_APPROVAL",
            "decision_rationale": "A read alone cannot authorize bucket policy or retention changes.",
            "recommended_action": "evaluate_exfiltration_patterns",
            "summary": "Review S3 activity before blocking the principal or changing retention.",
            "breakdown": {},
            "anomaly_score": 0.0,
        }
        self._apply_result(incident, result)
        return result

    def _evaluate_default(self, incident: UnifiedIncident) -> dict[str, Any]:
        severity_map = {"LOW": 2.0, "MEDIUM": 5.0, "HIGH": 8.0, "CRITICAL": 10.0}
        base = severity_map.get(incident.severity.upper(), 5.0)
        intel_report: dict[str, Any] = {}

        if incident.source_ip:
            intel_report = self._intel.get_ip_report(incident.source_ip)
            incident.intel_summary = intel_report

        return self._score_with_anomaly(incident, intel_report, base)

    def _score_with_anomaly(
        self,
        incident: UnifiedIncident,
        intel_report: dict[str, Any],
        base_severity: float,
    ) -> dict[str, Any]:
        features = self._build_anomaly_features(incident)
        field, value = next(iter(keys(incident)), ("", ""))
        entity = f"{incident.platform}:{scope(incident)}:{field}:{value}"
        anomaly_score = self._anomaly.predict(features, entity=entity) if features and incident.event_counts[0] else 0.0
        result = self._scoring.calculate_risk_score(
            intel_report,
            base_severity,
            anomaly_score=anomaly_score,
            review_reason=self._review_reason(incident),
        )
        result["anomaly_score"] = anomaly_score
        breakdown = dict(result.get("breakdown") or {})
        breakdown["anomaly_score"] = anomaly_score
        result["breakdown"] = breakdown
        self._apply_result(incident, result)
        return result

    @staticmethod
    def _review_reason(incident: UnifiedIncident) -> str:
        if os.getenv("LAB_MOCK_INTEL", "").lower() in {"1", "true", "yes"}:
            return "simulated intelligence"
        if incident.severity.strip().upper() == "CRITICAL":
            return "critical finding"
        for field, name in (("resource", "PROTECTED_RESOURCES"), ("action", "HIGH_IMPACT_ACTIONS")):
            values = {v.strip() for v in os.getenv(name, "").split(",") if v.strip()}
            if getattr(incident, field).strip() in values:
                return name.lower()
        return ""

    @staticmethod
    def _build_anomaly_features(incident: UnifiedIncident) -> dict[str, float]:
        ts = event_time(incident.timestamp)
        if not ts:
            return {}
        angle = math.tau * (ts.hour * 60 + ts.minute) / 1440
        one, five, hour = incident.event_counts
        return {
            "hour_sin": math.sin(angle),
            "hour_cos": math.cos(angle),
            "events_1m": float(one),
            "events_5m": float(five),
            "events_60m": float(hour),
        }

    @staticmethod
    def _apply_result(incident: UnifiedIncident, result: dict[str, Any]) -> None:
        incident.risk_score = float(result.get("risk_score", 0.0))
        incident.decision = str(result.get("decision", "IGNORE"))
        incident.anomaly_score = float(result.get("anomaly_score", 0.0))

    @staticmethod
    def _extract_guardduty_ip(raw_event: dict[str, Any]) -> str:
        detail = raw_event.get("detail", {})
        service = detail.get("service", {})
        action_info = service.get("action", {})
        if "networkConnectionAction" in action_info:
            return action_info["networkConnectionAction"].get("remoteIpDetails", {}).get("ipAddressV4", "")
        return ""

    @staticmethod
    def should_execute_playbook(decision: str) -> bool:
        return decision in {"AUTO_ISOLATE", "EVALUATE"}
