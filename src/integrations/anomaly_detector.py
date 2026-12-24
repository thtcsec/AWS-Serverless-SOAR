"""Calibrate both detectors against the upper tail of reviewed normal events."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
from statistics import mean, pstdev
from typing import Any


class AnomalyDetector:
    FEATURE_KEYS = ["hour_sin", "hour_cos", "events_1m", "events_5m", "events_60m"]

    def __init__(self) -> None:
        self._model: Any = None
        self._stats: list[tuple[float, float]] = []
        self._reference: list[float] = []
        self._entities: dict[str, AnomalyDetector] = {}

    @classmethod
    def configured(cls) -> AnomalyDetector:
        detector = cls()
        path = os.getenv("ANOMALY_BASELINE_FILE")
        if path:
            artifact = json.loads(Path(path).read_text(encoding="utf8"))
            if artifact["schema"] != 2:
                raise ValueError("Unsupported anomaly feature schema")
            for key, rows in artifact["entities"].items():
                child = cls()
                child.train(rows)
                detector._entities[key] = child
        return detector

    def train(self, historical_data: list[dict[str, float]]) -> bool:
        """Pass only vetted normal events, oldest first. Return True for fitted forest."""
        if len(historical_data) < 100:
            return False
        if any(not set(self.FEATURE_KEYS).issubset(row) for row in historical_data):
            raise ValueError("Incomplete behavioral vector")
        vectors = [self._extract_features(row) for row in historical_data]
        if not all(math.isfinite(x) for row in vectors for x in row):
            raise ValueError("Non-finite behavioral vector")
        split = len(vectors) * 4 // 5
        train, validation = vectors[:split], vectors[split:]
        self._stats = [(mean(col), pstdev(col) or 1.0) for col in zip(*train, strict=True)]
        self._model = None
        try:
            from sklearn.ensemble import IsolationForest
        except ImportError:
            pass
        else:
            self._model = IsolationForest(contamination="auto", random_state=42).fit(train)
        self._reference = [self._distance(row) for row in validation]
        return self._model is not None

    def _distance(self, vector: list[float]) -> float:
        if self._model is not None:
            return -float(self._model.score_samples([vector])[0])
        return max(abs(value - mu) / sigma for value, (mu, sigma) in zip(vector, self._stats, strict=True))

    def predict(self, event_features: dict[str, float], *, entity: str = "") -> float:
        if entity in self._entities:
            return self._entities[entity].predict(event_features)
        if not self._reference:
            return 0.0
        distance = self._distance(self._extract_features(event_features))
        tail = (1 + sum(x >= distance for x in self._reference)) / (1 + len(self._reference))
        return -1.0 if tail <= 0.05 else 0.5

    def is_anomalous(self, score: float, threshold: float = -0.5) -> bool:
        return score < threshold

    def _extract_features(self, data: dict[str, float]) -> list[float]:
        return [float(data.get(k, 0)) for k in self.FEATURE_KEYS]
