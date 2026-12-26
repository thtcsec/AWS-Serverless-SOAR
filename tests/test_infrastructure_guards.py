"""Prevent regressions in release permissions and high-impact runtime grants."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_workflows_use_pinned_actions_and_scoped_write():
    for path in (ROOT / ".github/workflows").glob("*.yml"):
        workflow = path.read_text(encoding="utf8")
        for action in re.findall(r"uses:\s*([^\s]+)", workflow):
            assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", action), action
        assert "pull_request_target:" not in workflow
        assert "contents: write" not in workflow.partition("  publish:")[0]
        assert workflow.count("actions/checkout@") == workflow.count("persist-credentials: false")


def test_runtime_privileges():
    terraform = ROOT / "terraform"
    files = [p for p in terraform.rglob("*.tf") if ".terraform" not in p.parts and ".lambda_build" not in p.parts]
    bundle = "\n".join(p.read_text(encoding="utf8") for p in files)
    assert ":latest" not in bundle
    for grant in [
        "iam:PutRolePolicy",
        "iam:PutUserPolicy",
        "lambda:UpdateFunctionCode",
        "iam:PassRole",
        "ec2:TerminateInstances",
        "s3:DeleteObject",
    ]:
        assert f'"{grant}"' not in bundle
    assert "arn:aws:ssm:*:*" not in bundle
    assert "arn:aws:iam::*:role/" not in bundle


def test_wait_never_authorizes_termination():
    workflow = (ROOT / "terraform/modules/soar/main.tf").read_text(encoding="utf8")
    assert "terminate-instance" not in workflow
    assert "TerminateInstance" not in workflow
    assert "ManualReviewRequired" in workflow


def test_event_delivery_covers_each_rule_and_preserves_the_envelope():
    events = (ROOT / "terraform/modules/events/main.tf").read_text(encoding="utf8")
    targets = re.findall(r"rule\s*=\s*aws_cloudwatch_event_rule\.(\w+)\.name", events)
    policy = events.split('resource "aws_sqs_queue_policy" "event_delivery"')[1].split(
        'resource "aws_cloudwatch_event_target"'
    )[0]
    allowed = re.findall(r"aws_cloudwatch_event_rule\.(\w+)\.arn", policy)
    assert len(targets) == 6
    assert sorted(targets) == sorted(allowed)
    assert '"aws:SourceArn"' in policy
    assert "input_transformer" not in events
    assert "aws_dynamodb_table.approvals.name" in events
    assert "states:StartExecution" not in events
