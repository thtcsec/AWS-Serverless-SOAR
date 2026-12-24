"""Tests for AWS Anomaly Detector."""

from unittest.mock import patch

import pytest

from src.integrations.anomaly_detector import AnomalyDetector


class TestAnomalyDetector:
    @pytest.fixture
    def detector(self):
        return AnomalyDetector()

    @pytest.fixture
    def normal_data(self):
        """Generate 100 normal data points."""
        return [
            {
                "hour_sin": 14.0,
                "hour_cos": 2.0,
                "events_1m": 5.0,
                "events_5m": 2.0,
                "events_60m": 10.0,
            }
            for _ in range(100)
        ]

    def test_predict_without_training(self, detector):
        features = {
            "hour_sin": 3.0,
            "hour_cos": 6.0,
            "events_1m": 90.0,
            "events_5m": 9.0,
            "events_60m": 100.0,
        }
        score = detector.predict(features)
        assert isinstance(score, float)

    def test_is_anomalous_threshold(self, detector):
        assert detector.is_anomalous(-0.8) is True
        assert detector.is_anomalous(-0.5) is False
        assert detector.is_anomalous(0.5) is False

    def test_train_with_insufficient_data(self, detector):
        result = detector.train([{"hour_sin": 1.0}])
        assert result is False

    def test_zscore_fallback_normal(self, detector, normal_data):
        # Load history manually (simulate fallback)
        with patch.dict("sys.modules", {"sklearn.ensemble": None}):
            detector.train(normal_data)

        normal_features = {
            "hour_sin": 14.0,
            "hour_cos": 2.0,
            "events_1m": 5.0,
            "events_5m": 2.0,
            "events_60m": 10.0,
        }
        score = detector.predict(normal_features)
        assert score >= 0.0  # Normal events should have positive score

    def test_zscore_fallback_anomalous(self, detector, normal_data):
        with patch.dict("sys.modules", {"sklearn.ensemble": None}):
            detector.train(normal_data)

        anomalous_features = {
            "hour_sin": 3.0,
            "hour_cos": 6.0,
            "events_1m": 95.0,
            "events_5m": 10.0,
            "events_60m": 500.0,
        }
        score = detector.predict(anomalous_features)
        assert score == -1.0  # Anomalous events should have negative score

    def test_extract_features_order(self, detector):
        data = {
            "hour_sin": 1.0,
            "hour_cos": 2.0,
            "events_1m": 3.0,
            "events_5m": 4.0,
            "events_60m": 5.0,
        }
        features = detector._extract_features(data)
        assert features == [1.0, 2.0, 3.0, 4.0, 5.0]

    def test_extract_features_missing_keys(self, detector):
        features = detector._extract_features({})
        assert features == [0.0, 0.0, 0.0, 0.0, 0.0]
