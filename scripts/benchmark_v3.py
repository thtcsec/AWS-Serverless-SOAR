"""Offline component comparison. Run from the repository root with python -m scripts.benchmark_v3."""

import hashlib
import importlib.util
import logging
import platform
import random
import subprocess
import tempfile
from pathlib import Path
from statistics import quantiles
from time import perf_counter_ns

from src.core.approval_store import MemoryApprovalStore
from src.core.correlator import IncidentCorrelator
from src.core.event_guard import EventGuard
from src.core.event_normalizer import UnifiedIncident
from src.integrations.scoring import ScoringEngine

REV = "2f5911d8d47fb77f05aa536a37fc12b19c8468c7"
N = 6000


def baseline(path, digest):
    data = subprocess.check_output(["git", "show", f"{REV}:{path}"])
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Unexpected historical source")
    with tempfile.TemporaryDirectory() as directory:
        file = Path(directory, "baseline.py")
        file.write_bytes(data)
        spec = importlib.util.spec_from_file_location("src.core.baseline", file)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


def cases():
    rng = random.Random(314159)
    for _ in range(N):
        malicious = rng.random() < 0.4
        severity = rng.choices([2, 5, 8, 10], [1, 2, 4, 3] if malicious else [6, 3, 1, 0.2])[0]
        intel = {}
        if rng.random() < 0.75:
            intel["virustotal"] = {"malicious": rng.randint(0, 36 if malicious else 8)}
        if rng.random() < 0.75:
            intel["abuseipdb"] = {"abuseConfidenceScore": rng.randint(0, 100 if malicious else 35)}
        anomaly = -1 if rng.random() < (0.35 if malicious else 0.05) else 0
        yield malicious, severity, intel, anomaly


def run(label, engine, graph):
    tp = tn = fp = fn = unsafe = missed = 0
    times = []
    for actual, severity, intel, anomaly in cases():
        start = perf_counter_ns()
        decision = engine.calculate_risk_score(intel, severity, anomaly)["decision"]
        times.append(perf_counter_ns() - start)
        positive = decision != "IGNORE"
        tp += actual and positive
        tn += not actual and not positive
        fp += not actual and positive
        fn += actual and not positive
        unsafe += decision == "AUTO_ISOLATE" and (not actual or severity == 10 or len(intel) < 2)
        missed += severity == 10 and not positive
    correct = 0
    for i in range(N // 2):
        kind = i % 8
        a = UnifiedIncident(
            incident_id=str(i),
            actor=f"user{i}",
            resource=f"vm{i}",
            source_ip="192.0.2.1",
            timestamp="2026-01-01T00:00:00Z",
            correlation_scope="lab",
        )
        b = a.model_copy(
            update=dict(
                incident_id=f"b{i}",
                actor=a.actor if kind in (0, 3, 4, 5, 6) else "other",
                resource=a.resource if kind in (1, 3) else "other",
                source_ip=a.source_ip if kind == 2 else "192.0.2.2",
                correlation_scope="other" if kind == 3 else "lab",
                timestamp={4: "invalid", 5: "2026-01-01T00:06:00Z", 6: "2026-01-01T00:04:00Z"}.get(
                    kind, "2026-01-01T00:01:00Z"
                ),
            )
        )
        store = graph()
        store.ingest(a)
        store.ingest(b)
        correct += bool(store.find_related(a.incident_id)) == (kind in (0, 1))
    print(
        f"| {label} | {tp} | {fp} | {tn} | {fn} | {tp / (tp + fp):.2%} | {tp / (tp + fn):.2%} | "
        f"{2 * tp / (2 * tp + fp + fn):.2%} | {fp / (fp + tn):.2%} | {fn / (fn + tp):.2%} | "
        f"{correct / (N // 2):.2%} | {unsafe} | {missed} | "
        f"{quantiles(times, n=100, method='inclusive')[94] / 1000:.2f} |"
    )


def replay():
    guard = EventGuard(MemoryApprovalStore({}))
    processed = []

    def process(event):
        processed.append(event)
        return {"statusCode": 200}

    for i in range(1000):
        event = dict(account="lab", source="aws.guardduty", id=str(i))
        guard.run(event, process)
        if guard.run(dict(event, delivery=2), process)["body"]["status"] != "duplicate":
            raise RuntimeError("Replay missed")
    if len(processed) != 1000:
        raise RuntimeError("Unexpected processing count")


if __name__ == "__main__":
    logging.disable(logging.INFO)
    old = baseline("src/integrations/scoring.py", "2dd016af358535a0a4b5d37054c64c130e5c5d83d7b9dc1dab5ff9391cc47065")
    corr = baseline("src/core/correlator.py", "d6e63697d09eec38d51f51fedafb7daa5aa44c057d9355adc77c2de9e261ef15")
    print(platform.system(), platform.python_version())
    run("v1.0.0", old.ScoringEngine, corr.IncidentCorrelator)
    run("v3.0.0", ScoringEngine, IncidentCorrelator)
    replay()
    print("1000 replays suppressed")
