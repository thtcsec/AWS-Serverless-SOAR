import hashlib
import hmac
import time
from unittest.mock import MagicMock

import pytest

from src.core.correlator import IncidentCorrelator, event_time
from src.core.event_guard import event_identity
from src.core.event_normalizer import UnifiedIncident
from src.core.policy import PolicyEngine
from src.integrations.scoring import ScoringEngine
from src.integrations.slack_interactions import _verify_slack_signature


def event(iid, minute, **kwargs):
    return UnifiedIncident(incident_id=iid, actor="alice", timestamp=f"2026-01-01T00:{minute:02d}:00Z", **kwargs)


@pytest.mark.parametrize("value", ["", "2026-03-01", "bad", "2026-01-01T00:00:00", None])
def test_reject_invalid_or_naive_times(value):
    assert event_time(value) is None


def test_offsets_rates_ttl_and_overwrite():
    now = [0]
    graph = IncidentCorrelator(ttl=10, clock=lambda: now[0])
    for minute in [0, 1, 5, 9]:
        graph.correlate(event(str(minute), minute))
    current = event("new", 5)
    current.timestamp = "2026-01-01T07:05:00+07:00"
    graph.correlate(current)
    assert current.event_counts == (2, 3, 4)
    change = event("5", 5)
    change.actor = "bob"
    graph.ingest(change)
    assert graph.find_related("5") == []
    now[0] = 10
    assert graph.find_related("new") == []
    assert not graph._index


def test_remote_cold_start_skips_expired_and_raw_data():
    class Store:
        rows = []

        def record(self, partition, incident, expires_at):
            assert "raw_event" not in incident
            self.rows.append({"incident": incident, "expires_at": expires_at})
            return self.rows

    store = Store()
    for iid in ["old", "a"]:
        IncidentCorrelator(store=store).correlate(event(iid, 0))
    store.rows[0]["expires_at"] = 0
    assert [x.incident_id for x in IncidentCorrelator(store=store).correlate(event("b", 1))] == ["a"]


def test_maximum_severity_and_incomplete_intel():
    report = {"virustotal": {"malicious": 50}}
    decision = ScoringEngine.calculate_risk_score(report, 8)
    assert decision["intel_status"] == "PARTIAL"
    assert decision["decision"] == "REQUIRE_APPROVAL"
    report["abuseipdb"] = {"abuseConfidenceScore": 0}
    assert ScoringEngine.calculate_risk_score(report, 10)["decision"] == "REQUIRE_APPROVAL"
    assert ScoringEngine.contextual_score(100, None, None, None, None) == {"score": 100, "coverage": 0.3}


def test_protected_resource(monkeypatch):
    monkeypatch.setenv("PROTECTED_RESOURCES", "prod")
    assert PolicyEngine().evaluate(event("a", 0, resource="prod"))["decision"] == "REQUIRE_APPROVAL"


def test_slack_signature_and_clock(monkeypatch):
    monkeypatch.delenv("SLACK_SIGNING_SECRET", raising=False)
    assert not _verify_slack_signature({}, b"x")
    monkeypatch.setenv("SLACK_SIGNING_SECRET", "test")
    for ts, expected in [(str(int(time.time())), True), ("bad", False), ("1", False)]:
        sig = hmac.new(b"test", f"v0:{ts}:x".encode(), hashlib.sha256).hexdigest()
        headers = {"x-slack-request-timestamp": ts, "x-slack-signature": "v0=" + sig}
        assert _verify_slack_signature(headers, b"x") is expected
        assert not _verify_slack_signature(headers, b"y")


def test_block_direct_commands(monkeypatch):
    from src.core.pipeline import IncidentPipeline

    monkeypatch.delenv("ALLOW_DIRECT_APPROVALS", raising=False)
    pipe = IncidentPipeline(registry=MagicMock())
    assert pipe.process({"approval_action": "approve", "actor": "admin"})["statusCode"] == 403


def test_delivery_metadata_is_not_identity():
    data = {"source": "aws.iam", "account": "123", "detail": {"eventID": "a"}}
    assert event_identity(data) == event_identity(dict(data, receiveTimestamp="later"))

    from src.core.approval_store import MemoryApprovalStore
    from src.core.event_guard import EventGuard, claim_key

    store = MemoryApprovalStore(records={})
    store.put({"incident_id": claim_key(data), "status": "completed"})
    process = MagicMock()
    assert EventGuard(store).run(data, process)["body"]["status"] == "duplicate"
    process.assert_not_called()


def test_slack_approver_scope(monkeypatch):
    import json

    from src.integrations import slack_interactions as slack

    payload = {"team": {"id": "T1"}, "user": {"id": "U1"}, "actions": [{"action_id": "soar_approve", "value": "abc"}]}
    monkeypatch.setattr(slack, "_verify_slack_signature", lambda *_: True)
    resume = MagicMock(return_value={"statusCode": 200})
    monkeypatch.setattr(slack.pipeline, "resume_approval", resume)

    def invoke():
        return slack.handle_slack_interaction({"body": json.dumps(payload)})["statusCode"]

    monkeypatch.setenv("SLACK_APPROVER_IDS", "T2:U1")
    assert invoke() == 403
    resume.assert_not_called()
    monkeypatch.setenv("SLACK_APPROVER_IDS", "T1:U1")
    assert invoke() == 200
    resume.assert_called_once_with(incident_id="abc", action="approve", actor="slack:T1:U1")


def test_dynamo_cold_start():
    import boto3
    from moto import mock_aws

    from src.core.correlation_store import DynamoIndex

    with mock_aws():
        table = boto3.resource("dynamodb", region_name="us-east-1").create_table(
            TableName="soar-index",
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "entity", "KeyType": "HASH"}, {"AttributeName": "iid", "KeyType": "RANGE"}],
            AttributeDefinitions=[{"AttributeName": field, "AttributeType": "S"} for field in ("entity", "iid")],
        )
        IncidentCorrelator(store=DynamoIndex(table)).correlate(event("one", 0))
        related = IncidentCorrelator(store=DynamoIndex(table)).correlate(event("two", 1))
        assert [r.incident_id for r in related] == ["one"]


def test_untrusted_process_parameters_never_reach_transport():
    from src.core.process_containment import ProcessContainment

    target = ("i-test",)
    containment = ProcessContainment(MagicMock())
    containment._run_command = MagicMock()
    assert not containment.kill_process(*target, "0")
    assert not containment.kill_process(*target, "invalid")
    assert not containment.kill_by_name(*target, ".*")
    assert not containment.quarantine_file(*target, "/tmp/../outside")
    containment._run_command.assert_not_called()


def test_mock_intelligence_requires_review(monkeypatch):
    monkeypatch.setenv("LAB_MOCK_INTEL", "true")
    assert PolicyEngine().evaluate(event("a", 0, source_ip="192.0.2.1"))["decision"] == "REQUIRE_APPROVAL"


def test_webhook_redirect_is_rejected(monkeypatch, caplog):
    from src.integrations.slack_notifier import SlackNotifier

    notifier = SlackNotifier.__new__(SlackNotifier)
    notifier.webhook_url = "https://hooks.slack.com/services/test-private-path"
    post = MagicMock(return_value=MagicMock(status_code=307))
    monkeypatch.setattr("requests.post", post)
    with pytest.raises(RuntimeError):
        notifier._send_slack_message({})
    assert post.call_args.kwargs["allow_redirects"] is False
    assert "test-private-path" not in caplog.text


def test_internal_addresses_stay_local(monkeypatch):
    from src.integrations.intel import ThreatIntelService

    monkeypatch.delenv("LAB_MOCK_INTEL", raising=False)
    get = MagicMock()
    monkeypatch.setattr("requests.get", get)
    intel = ThreatIntelService()
    intel.vt_api_key = intel.abuse_api_key = "test"
    for value in ("10.1.2.3", "::1", "internal.example", "169.254.169.254"):
        assert "error" in intel.get_ip_report(value)
    get.assert_not_called()


@pytest.mark.parametrize("backend", ["dynamodb", "firestore", "unsupported"])
def test_misconfigured_approval_store_fails_closed(monkeypatch, backend):
    from src.core.approval_store import get_approval_store

    monkeypatch.setenv("APPROVAL_STORE", backend)
    monkeypatch.delenv("APPROVAL_TABLE", raising=False)
    monkeypatch.setenv("APPROVAL_FIRESTORE_COLLECTION", "")
    with pytest.raises(ValueError):
        get_approval_store()
