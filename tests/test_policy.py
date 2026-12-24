"""Tests for PolicyEngine anomaly wiring."""

from unittest.mock import MagicMock

from src.core.event_normalizer import UnifiedIncident
from src.core.policy import PolicyEngine
from src.integrations.scoring import ScoringEngine


class TestPolicyAnomalyWiring:
    def test_anomaly_boost_applied_to_risk_score(self):
        anomaly = MagicMock()
        anomaly.predict.return_value = -0.8

        intel = MagicMock()
        intel.get_ip_report.return_value = {}

        policy = PolicyEngine(
            intel_service=intel,
            scoring_engine=ScoringEngine(),
            anomaly_detector=anomaly,
        )
        incident = UnifiedIncident(
            incident_id="t1",
            timestamp="2026-01-01T00:00:00Z",
            event_counts=(1, 1, 1),
            raw_event_type="GuardDutyFinding",
            severity="HIGH",
            source_ip="1.2.3.4",
            raw_event={"detail": {"severity": 8.0}},
        )

        result = policy.evaluate(incident)

        assert result["anomaly_score"] == -0.8
        assert result["breakdown"]["anomaly_boost"] == 15.0
        assert incident.anomaly_score == -0.8
        # severity 10 * 3 + 15 = 45 → REQUIRE_APPROVAL
        assert result["risk_score"] == 45.0
        assert result["decision"] == "REQUIRE_APPROVAL"

    def test_critical_cold_start_requires_review_without_double_counting(self):
        incident = UnifiedIncident(severity="CRITICAL", timestamp="2026-01-01T00:00:00Z")
        result = PolicyEngine().evaluate(incident)
        assert result["risk_score"] == 30
        assert result["intel_status"] == "UNKNOWN"
        assert result["anomaly_score"] == 0
        assert result["decision"] == "REQUIRE_APPROVAL"

    def test_s3_evaluate_skips_anomaly_scoring(self):
        policy = PolicyEngine()
        incident = UnifiedIncident(incident_id="s3", raw_event_type="S3CloudTrailEvent")
        result = policy.evaluate(incident)
        assert result["decision"] == "REQUIRE_APPROVAL"
        assert result["anomaly_score"] == 0.0
