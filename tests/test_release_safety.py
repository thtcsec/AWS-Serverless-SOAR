import pytest

from src.core.correlator import IncidentCorrelator
from src.core.event_normalizer import UnifiedIncident
from src.core.policy import PolicyEngine
from src.integrations.scoring import ScoringEngine


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf"), True])
def test_invalid_signals_are_rejected(value):
    with pytest.raises(ValueError):
        ScoringEngine.calculate_risk_score({}, value)
    with pytest.raises(ValueError):
        ScoringEngine.calculate_risk_score({}, 5, anomaly_score=value)


@pytest.mark.parametrize("actor", ["  ", " UNKNOWN ", " anonymous ", " 192.0.2.1 "])
def test_empty_or_shared_network_identity_is_not_a_link(actor):
    item = UnifiedIncident(actor=actor, source_ip="192.0.2.1", timestamp="2026-01-01T00:00:00Z")
    assert IncidentCorrelator.confidence(item, item.model_copy()) == 0


def test_protected_resource_with_outer_spaces(monkeypatch):
    monkeypatch.delenv("LAB_MOCK_INTEL", raising=False)
    monkeypatch.setenv("PROTECTED_RESOURCES", "primary")
    assert PolicyEngine._review_reason(UnifiedIncident(resource=" primary ")) == "protected_resources"
