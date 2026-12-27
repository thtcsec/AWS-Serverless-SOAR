"""Bounded event-time graph and entity event counts."""

from __future__ import annotations

import hashlib
import json
from collections import OrderedDict, defaultdict, deque
from datetime import UTC, datetime
from threading import RLock
from time import monotonic, time
from typing import Any

from .event_normalizer import UnifiedIncident

CORRELATION_WINDOW_SECONDS = 300


def event_time(value: str) -> datetime | None:
    try:
        ts = datetime.fromisoformat(value)
        return ts.astimezone(UTC) if ts.tzinfo else None
    except (ValueError, TypeError, OverflowError):
        return None


def scope(item: UnifiedIncident) -> str:
    if item.correlation_scope:
        return item.correlation_scope
    raw = item.raw_event
    project = raw.get("resource") or {}
    label = project.get("labels") if isinstance(project, dict) else None
    label = label if isinstance(label, dict) else {}
    account = raw.get("account") or label.get("project_id")
    if not account:
        path = raw.get("resourceName") or raw.get("logName") or ""
        account = path.split("projects/", 1)[1].split("/")[0] if "projects/" in path else ""
    return str(account or "")


def keys(item: UnifiedIncident):
    for field in ("actor", "resource"):
        value = getattr(item, field).strip()
        if value and value.lower() not in {"unknown", "anonymous", "n/a", "-"} and value != item.source_ip.strip():
            yield field, value


class IncidentCorrelator:
    def __init__(self, *, ttl=3600, capacity=10000, clock=monotonic, store=None) -> None:
        if ttl <= 0 or capacity < 1:
            raise ValueError("Invalid retention bounds")
        self._store = store
        self._ttl, self._capacity, self._clock = ttl, capacity, clock
        self._incidents: dict[str, UnifiedIncident] = {}
        self._expiry: OrderedDict[str, float] = OrderedDict()
        self._index: dict[tuple[str, str], set[str]] = defaultdict(set)
        self._lock = RLock()

    def correlate(self, item: UnifiedIncident) -> list[UnifiedIncident]:
        """Use an isolated view for remote queries so expired rows cannot linger locally."""
        ts = event_time(item.timestamp)
        if not ts or not item.incident_id:
            return []
        view = self
        if self._store is not None:
            view = IncidentCorrelator(capacity=self._capacity)
            now = int(time())
            row = item.model_dump(
                include={"incident_id", "actor", "resource", "timestamp", "severity", "source_ip", "platform"}
            )
            row["correlation_scope"] = scope(item)
            for field, value in keys(item):
                identity = json.dumps([item.platform, scope(item), field, value])
                partition = hashlib.sha256(identity.encode()).hexdigest()
                for entry in self._store.record(partition, row, now + self._ttl):
                    if entry["expires_at"] > now:
                        view.ingest(UnifiedIncident.model_validate(entry["incident"]))
        with view._lock:
            view.ingest(item)
            item.event_counts = view.counts(item)
            return view.find_related(item.incident_id)

    def _forget(self, iid: str) -> None:
        previous = self._incidents.pop(iid)
        del self._expiry[iid]
        for key in keys(previous):
            self._index[key].discard(iid)
            if not self._index[key]:
                del self._index[key]

    def _expire(self) -> None:
        now = self._clock()
        while self._expiry and next(iter(self._expiry.values())) <= now:
            self._forget(next(iter(self._expiry)))

    def ingest(self, incident: UnifiedIncident) -> None:
        with self._lock:
            self._expire()
            iid = incident.incident_id
            if not iid or not event_time(incident.timestamp):
                return
            if iid in self._incidents:
                self._forget(iid)
            while len(self._expiry) >= self._capacity:
                self._forget(next(iter(self._expiry)))
            self._incidents[iid] = incident.model_copy(update={"raw_event": {}, "correlation_scope": scope(incident)})
            self._expiry[iid] = self._clock() + self._ttl
            for key in keys(incident):
                self._index[key].add(iid)

    @staticmethod
    def confidence(a: UnifiedIncident, b: UnifiedIncident) -> float:
        ta, tb = event_time(a.timestamp), event_time(b.timestamp)
        if not ta or not tb:
            return 0
        delta = abs((ta - tb).total_seconds())
        if delta > CORRELATION_WINDOW_SECONDS:
            return 0
        sa, sb = scope(a), scope(b)
        if a.platform != b.platform or sa != sb:
            return 0
        shared = set(keys(a)).intersection(keys(b))
        if not shared:
            return 0
        score: float = sum(30 if field == "resource" else 25 for field, _ in shared)
        if sa:
            score += 15
        if a.source_ip and a.source_ip == b.source_ip and a.source_ip != "unknown":
            score += 15
        score += 10 * (1 - delta / CORRELATION_WINDOW_SECONDS)
        return score / 100

    def find_related(self, incident_id: str) -> list[UnifiedIncident]:
        with self._lock:
            self._expire()
            target = self._incidents.get(incident_id)
            if not target:
                return []
            return self._related(target)

    def _related(self, target):
        incident_id = target.incident_id
        candidates = set().union(*(self._index.get(k, set()) for k in keys(target)))
        candidates.discard(incident_id)
        return [
            self._incidents[k].model_copy(deep=True)
            for k in sorted(candidates)
            if self.confidence(target, self._incidents[k]) >= 0.30
        ]

    def counts(self, incident: UnifiedIncident) -> tuple[int, int, int]:
        with self._lock:
            self._expire()
            ts = event_time(incident.timestamp)
            key = next(iter(keys(incident)), None)
            if not ts or not key:
                return (0, 0, 0)
            ages = []
            for iid in self._index.get(key, set()):
                item = self._incidents[iid]
                when = event_time(item.timestamp)
                if when and item.platform == incident.platform and scope(item) == scope(incident):
                    ages.append((ts - when).total_seconds())

            def count(window: int) -> int:
                return sum(0 <= age < window for age in ages)

            return count(60), count(300), count(3600)

    def get_campaign_summary(self) -> list[dict[str, Any]]:
        with self._lock:
            self._expire()
            return self._summary()

    def _summary(self) -> list[dict[str, Any]]:
        visited: set[str] = set()
        campaigns: list[dict[str, Any]] = []

        for iid in self._incidents:
            if iid in visited:
                continue

            cluster = self._build_cluster(iid, visited)
            if len(cluster) > 1:
                incidents = [self._incidents[c] for c in cluster]
                campaigns.append(
                    {
                        "campaign_id": f"CAMP-{iid[:8]}",
                        "incident_count": len(cluster),
                        "platforms": list({i.platform for i in incidents}),
                        "actors": list({i.actor for i in incidents if i.actor}),
                        "source_ips": list({i.source_ip for i in incidents if i.source_ip}),
                        "severity": max((i.severity for i in incidents), key=self._severity_rank),
                        "incident_ids": cluster,
                    }
                )

        return campaigns

    def _build_cluster(self, start_id: str, visited: set[str]) -> list[str]:
        # Require a direct edge to the seed so weak chains cannot bridge campaigns.
        queue = deque([start_id])
        cluster = []
        visited.add(start_id)
        while queue:
            current = queue.popleft()
            cluster.append(current)
            if current != start_id:
                continue
            for related in self._related(self._incidents[current]):
                iid = related.incident_id
                if iid not in visited:
                    visited.add(iid)
                    queue.append(iid)
        return cluster

    @staticmethod
    def _severity_rank(severity: str) -> int:
        return {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}.get(severity, 0)
