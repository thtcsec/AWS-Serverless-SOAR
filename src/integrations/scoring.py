import logging
import math
from typing import Any

from ..core.policy_config import get_policy_config

logger = logging.getLogger(__name__)

_policy = get_policy_config()


class ScoringEngine:
    """Engine to calculate risk scores based on multi-source intelligence."""

    ANOMALY_BOOST = float(_policy["anomaly_boost"])
    ANOMALY_FLAG_THRESHOLD = float(_policy["anomaly_flag_threshold"])
    IGNORE_THRESHOLD = float(_policy["ignore_threshold"])
    AUTO_ISOLATE_THRESHOLD = float(_policy["auto_isolate_threshold"])

    @staticmethod
    def contextual_score(
        severity: float,
        intelligence: float | None,
        criticality: float | None,
        anomaly: float | None,
        impact: float | None,
    ) -> dict[str, float]:
        """Shadow evaluation only. Do not apply legacy response thresholds to this score."""
        values = (severity, intelligence, criticality, anomaly, impact)
        weighted = [(w, x) for w, x in zip((30, 20, 20, 15, 15), values, strict=True) if x is not None]
        if any(not 0 <= x <= 100 for _, x in weighted):
            raise ValueError("Context signals must be in [0,100]")
        coverage = sum(w for w, _ in weighted)
        return {"score": round(sum(w * x for w, x in weighted) / coverage, 2), "coverage": coverage / 100}

    @staticmethod
    def calculate_risk_score(
        intel_data: dict[str, Any],
        initial_severity: float,
        anomaly_score: float = 0.0,
        *,
        review_reason: str = "",
    ) -> dict[str, Any]:
        """
        Calculate a weighted risk score (0-100).
        Formula: (VT_malicious * 2) + (Abuse_score * 0.5) + (Initial_Severity * 3) + Anomaly_boost
        Anomaly_boost applies when anomaly_score < anomaly_flag_threshold (from Nickel policy).
        """

        if type(initial_severity) not in (int, float) or not 0 <= initial_severity <= 10:
            raise ValueError("Severity must be numeric and within [0, 10]")
        if type(anomaly_score) not in (int, float) or not math.isfinite(anomaly_score):
            raise ValueError("Anomaly score must be finite")

        def signal(provider: str, field: str, limit: int) -> int | None:
            report = intel_data.get(provider)
            if not isinstance(report, dict) or report.get("error"):
                return None
            value = report.get(field)
            return value if type(value) is int and 0 <= value <= limit else None

        vt = signal("virustotal", "malicious", 10000)
        abuse = signal("abuseipdb", "abuseConfidenceScore", 100)
        observed = int(vt is not None) + int(abuse is not None)
        intel_status = ("UNKNOWN", "PARTIAL", "KNOWN")[observed]
        vt_malicious, abuse_score = vt or 0, abuse or 0

        anomaly_boost = ScoringEngine.ANOMALY_BOOST if anomaly_score < ScoringEngine.ANOMALY_FLAG_THRESHOLD else 0.0

        raw_score = (vt_malicious * 2) + (abuse_score * 0.5) + (initial_severity * 3) + anomaly_boost
        normalized_score = min(float(raw_score), 100.0)

        decision = ScoringEngine._determine_decision(normalized_score)
        if initial_severity >= 10:
            review_reason = review_reason or "maximum severity"
        if decision == "AUTO_ISOLATE" and observed < 2:
            review_reason = review_reason or "incomplete intelligence"
        if review_reason:
            decision = "REQUIRE_APPROVAL"
        rationale = ScoringEngine._build_rationale(
            normalized_score=normalized_score,
            decision=decision,
            vt_malicious=vt,
            abuse_score=abuse,
            initial_severity=initial_severity,
            anomaly_boost=anomaly_boost,
        )

        if review_reason:
            rationale["decision_rationale"] = (
                f"Analyst approval required ({review_reason}), score {normalized_score:.1f}."
            )
        signals = [v for v in (min(100, vt * 5) if vt is not None else None, abuse) if v is not None]
        shadow = ScoringEngine.contextual_score(
            initial_severity * 10,
            max(signals) if signals else None,
            None,
            (100 if anomaly_boost else 0) if anomaly_score else None,
            None,
        )
        return {
            "risk_v2_shadow": shadow,
            "intel_status": intel_status,
            "review_reason": review_reason,
            "risk_score": normalized_score,
            "decision": decision,
            "decision_rationale": rationale["decision_rationale"],
            "recommended_action": rationale["recommended_action"],
            "summary": rationale["summary"],
            "breakdown": {
                "vt_malicious": vt,
                "abuse_confidence": abuse,
                "initial_severity": initial_severity,
                "anomaly_boost": anomaly_boost,
            },
        }

    @staticmethod
    def _determine_decision(normalized_score: float) -> str:
        if normalized_score >= ScoringEngine.AUTO_ISOLATE_THRESHOLD:
            return "AUTO_ISOLATE"
        if normalized_score >= ScoringEngine.IGNORE_THRESHOLD:
            return "REQUIRE_APPROVAL"
        return "IGNORE"

    @staticmethod
    def _build_rationale(
        *,
        normalized_score: float,
        decision: str,
        vt_malicious: int | None,
        abuse_score: int | None,
        initial_severity: float,
        anomaly_boost: float,
    ) -> dict[str, str]:
        risk_drivers = [
            f"severity={initial_severity}",
            f"vt_malicious={vt_malicious}",
            f"abuse_confidence={abuse_score}",
        ]
        if anomaly_boost:
            risk_drivers.append(f"anomaly_boost={anomaly_boost}")

        if decision == "AUTO_ISOLATE":
            recommended_action = "Isolate resource immediately and preserve forensic evidence."
        elif decision == "REQUIRE_APPROVAL":
            recommended_action = "Escalate for analyst approval before containment."
        else:
            recommended_action = "Record the event and continue monitoring for escalation."

        return {
            "decision_rationale": (
                f"Score {normalized_score:.1f} mapped to {decision} using thresholds "
                f"< {ScoringEngine.IGNORE_THRESHOLD:.0f} = IGNORE, "
                f"{ScoringEngine.IGNORE_THRESHOLD:.0f}-"
                f"{ScoringEngine.AUTO_ISOLATE_THRESHOLD - 0.1:.1f} = REQUIRE_APPROVAL, "
                f">= {ScoringEngine.AUTO_ISOLATE_THRESHOLD:.0f} = AUTO_ISOLATE."
            ),
            "recommended_action": recommended_action,
            "summary": f"Decision {decision} based on {', '.join(risk_drivers)}.",
        }
