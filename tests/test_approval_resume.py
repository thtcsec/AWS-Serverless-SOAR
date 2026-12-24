"""Human approval persist + resume path."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from src.core.approval_store import MemoryApprovalStore, build_pending_record
from src.core.event_normalizer import UnifiedIncident
from src.core.pipeline import IncidentPipeline
from src.playbooks.registry import PlaybookRegistry


def _pending_pipeline():
    store = MemoryApprovalStore(records={})
    incident = _incident()
    store.put(
        build_pending_record(
            incident_id=incident.incident_id,
            raw_event=incident.raw_event,
            incident_snapshot=incident.model_dump(exclude={"raw_event"}),
            score_result={},
        )
    )
    return IncidentPipeline(registry=PlaybookRegistry(), approval_store=store), store, incident.incident_id


@patch("src.core.pipeline.SlackNotifier")
def test_redelivery_does_not_reset_or_notify_pending_approval(mock_slack):
    store = MemoryApprovalStore(records={})
    pipe = IncidentPipeline(registry=PlaybookRegistry(), approval_store=store)
    incident = _incident()
    incident_id = incident.incident_id
    pipe._policy = MagicMock()
    pipe._policy.evaluate.return_value = {}
    incident.decision = "REQUIRE_APPROVAL"
    event = {"id": "stable-delivery"}
    with patch("src.core.pipeline.EventNormalizer.normalize", return_value=incident):
        assert pipe.process(event)["body"]["status"] == "pending_approval"
        original = store.get(incident_id)
        assert pipe.process(event)["body"]["status"] == "duplicate"
    assert store.get(incident_id) == original
    mock_slack.return_value.send_interactive_approval.assert_called_once()


def test_expired_approval_never_dispatches():
    import time

    pipe, store, incident_id = _pending_pipeline()
    record = store.get(incident_id)
    record["expires_at"] = int(time.time()) - 1
    store.put(record)
    with patch.object(pipe._registry, "dispatch") as dispatch:
        assert pipe.resume_approval(incident_id=incident_id, action="approve")["statusCode"] == 409
        dispatch.assert_not_called()
    assert store.get(incident_id)["status"] == "expired"


def test_expiry_is_checked_atomically_when_claiming():
    import time

    pipe, store, incident_id = _pending_pipeline()
    record = store.get(incident_id)
    record["expires_at"] = int(time.time()) - 1
    store.put(record)
    assert not store.transition(incident_id, "pending", "executing", require_unexpired=True)
    assert store.get(incident_id)["status"] == "pending"


def test_status_reports_stalled_execution_without_replaying():
    from datetime import UTC, datetime, timedelta

    pipe, store, incident_id = _pending_pipeline()
    record = store.get(incident_id)
    record["status"] = "executing"
    record["updated_at"] = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    store.put(record)
    with patch.object(pipe._registry, "dispatch") as dispatch:
        with patch.dict("os.environ", {"ALLOW_DIRECT_APPROVALS": "true"}):
            result = pipe.process({"approval_action": "status", "incident_id": incident_id})
        assert result["body"]["status"] == "stalled"
        assert result["body"]["requires_review"] is True
        assert pipe.resume_approval(incident_id=incident_id, action="approve")["statusCode"] == 409
        dispatch.assert_not_called()
    assert store.get(incident_id)["status"] == "executing"


def test_concurrent_approvals_only_dispatch_once():
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    pipe, store, incident_id = _pending_pipeline()
    started, release = Event(), Event()

    def execute(_):
        started.set()
        assert release.wait(5)
        return {"statusCode": 200, "body": {"status": "executed"}}

    with patch.object(pipe, "_execute_playbook", side_effect=execute) as dispatch:
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(pipe.resume_approval, incident_id=incident_id, action="approve")
            try:
                assert started.wait(5)
                second = pipe.resume_approval(incident_id=incident_id, action="approve")
                assert second["statusCode"] == 409
            finally:
                release.set()
            assert first.result()["statusCode"] == 200
        dispatch.assert_called_once()
    assert store.get(incident_id)["status"] == "executed"


def test_failed_playbook_is_not_marked_executed():
    pipe, store, incident_id = _pending_pipeline()
    with patch.object(pipe._registry, "dispatch", return_value={"status": "failed"}):
        result = pipe.resume_approval(incident_id=incident_id, action="approve")
    assert result["statusCode"] == 500
    assert store.get(incident_id)["status"] == "failed"


def test_playbook_exception_records_failed_state():
    import pytest

    pipe, store, incident_id = _pending_pipeline()
    with (
        patch.object(pipe._registry, "dispatch", side_effect=RuntimeError("provider unavailable")),
        pytest.raises(RuntimeError, match="provider unavailable"),
    ):
        pipe.resume_approval(incident_id=incident_id, action="approve")
    assert store.get(incident_id)["status"] == "failed"


def test_approve_reject_race_uses_atomic_transition():
    pipe, store, incident_id = _pending_pipeline()
    with patch.object(store, "transition", return_value=False), patch.object(pipe._registry, "dispatch") as dispatch:
        assert pipe.resume_approval(incident_id=incident_id, action="approve")["statusCode"] == 409
        assert pipe.resume_approval(incident_id=incident_id, action="reject")["statusCode"] == 409
        dispatch.assert_not_called()


def _incident() -> UnifiedIncident:
    return UnifiedIncident(
        incident_id="inc-approve-1",
        platform="aws",
        severity="MEDIUM",
        action="CreateAccessKey",
        resource="arn:aws:iam::123:user/alice",
        resource_type="iam_user",
        raw_event_type="IAMCloudTrailEvent",
        decision="REQUIRE_APPROVAL",
        risk_score=55.0,
        raw_event={"source": "aws.iam", "detail": {"eventName": "CreateAccessKey"}},
    )


@patch("src.core.pipeline.SlackNotifier")
def test_request_approval_persists_and_notifies(mock_slack_cls):
    store = MemoryApprovalStore(records={})
    registry = PlaybookRegistry()
    pipe = IncidentPipeline(registry=registry, approval_store=store)
    mock_slack_cls.return_value.send_interactive_approval.return_value = {"notification_sent": True}

    inc = _incident()
    inc.anomaly_score = -0.8
    inc.threat_classification = {"mitre_ttps": ["T1078"]}
    pipe._request_approval(inc, {"summary": "needs review", "decision": "REQUIRE_APPROVAL"})

    pending = store.get("inc-approve-1")
    assert pending is not None
    assert pending["status"] == "pending"
    payload = mock_slack_cls.return_value.send_interactive_approval.call_args[0][0]
    assert payload["anomaly_score"] == -0.8
    assert payload["mitre_ttps"] == ["T1078"]


def test_resume_reject():
    store = MemoryApprovalStore(records={})
    store.put(
        build_pending_record(
            incident_id="inc-approve-1",
            raw_event={"source": "aws.iam"},
            incident_snapshot=_incident().model_dump(exclude={"raw_event"}),
            score_result={},
        )
    )
    pipe = IncidentPipeline(registry=PlaybookRegistry(), approval_store=store)
    result = pipe.resume_approval(incident_id="inc-approve-1", action="reject", actor="analyst")
    assert result["statusCode"] == 200
    assert result["body"]["status"] == "rejected"
    assert store.get("inc-approve-1")["status"] == "rejected"


def test_resume_approve_dispatches_playbook():
    store = MemoryApprovalStore(records={})
    inc = _incident()
    store.put(
        build_pending_record(
            incident_id=inc.incident_id,
            raw_event=inc.raw_event,
            incident_snapshot=inc.model_dump(exclude={"raw_event"}),
            score_result={},
        )
    )

    playbook = MagicMock()
    playbook.can_handle.return_value = True
    playbook.execute.return_value = {"status": "ok", "mode": "dry_run"}

    registry = PlaybookRegistry()
    registry.register(playbook)
    # PlaybookRegistry may use different API — check dispatch
    pipe = IncidentPipeline(registry=registry, approval_store=store)

    with patch.object(pipe._registry, "dispatch", return_value={"status": "executed", "ok": True}) as mock_dispatch:
        result = pipe.resume_approval(incident_id=inc.incident_id, action="approve", actor="slack:alice")
        assert result["statusCode"] == 200
        mock_dispatch.assert_called_once()
        called_incident = mock_dispatch.call_args[0][0]
        assert called_incident.decision == "AUTO_ISOLATE"
        assert called_incident.pipeline_options.get("approved_by") == "slack:alice"
    assert store.get(inc.incident_id)["status"] == "executed"


def test_process_approval_action_envelope():
    store = MemoryApprovalStore(records={})
    store.put(
        build_pending_record(
            incident_id="inc-approve-1",
            raw_event={"source": "aws.iam"},
            incident_snapshot=_incident().model_dump(exclude={"raw_event"}),
            score_result={},
        )
    )
    pipe = IncidentPipeline(registry=PlaybookRegistry(), approval_store=store)
    with patch.dict("os.environ", {"ALLOW_DIRECT_APPROVALS": "true"}):
        result = pipe.process({"approval_action": "reject", "incident_id": "inc-approve-1", "actor": "api"})
    assert result["body"]["status"] == "rejected"
